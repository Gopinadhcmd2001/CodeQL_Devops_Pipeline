#!/usr/bin/env python3
"""
CodeQL Scan Database Update Script

This script fetches open CodeQL alerts from GitHub repositories and updates the MongoDB database
with current scan data. It's designed to be called from CI/CD pipelines to maintain up-to-date
CodeQL scan information without running a full scan.

Usage:
    python update_codeQL_scan_DB.py -w <workspace> -t <token> -bn <branch> -r <repo> -sm <module> -sc <category> -incpth <paths> -db <host> -m <dbname>

Example:
    python update_codeQL_scan_DB.py -w /workspace -t $GITHUB_TOKEN -bn main -r myorg/myrepo -sm MyProject -sc default -incpth "src/**" -db mongodb.example.com -m codeql_metrics
"""

import sys
import argparse
import subprocess
import urllib.parse
from datetime import datetime
from socket import gethostbyname

# Optional imports - install if not available
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    print("requests not found - attempting to install automatically...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "requests"])
        print("Successfully installed requests")
        import requests
        REQUESTS_AVAILABLE = True
    except Exception as e:
        REQUESTS_AVAILABLE = False
        print(f"Warning: Failed to install requests. Error: {e}")
        sys.exit(1)

try:
    from pymongo import MongoClient
    MONGODB_AVAILABLE = True
except ImportError:
    print("pymongo not found - attempting to install automatically...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pymongo"])
        print("Successfully installed pymongo")
        from pymongo import MongoClient
        MONGODB_AVAILABLE = True
    except Exception as e:
        MONGODB_AVAILABLE = False
        print(f"Warning: Failed to install pymongo - MongoDB storage will be disabled. Error: {e}")


def fetch_open_codeql_alerts(repo_full_name, token, branch_name=None, include_path=None):
    """
    Fetch open CodeQL alerts from GitHub API filtered by branch and path.
    
    Args:
        repo_full_name (str): Repository in owner/repo format
        token (str): GitHub API token
        branch_name (str): Filter by branch name (optional)
        include_path (str): Filter by file path - can be comma-separated list (optional)
    
    Returns:
        list: List of open alerts with relevant information
    """
    if not REQUESTS_AVAILABLE:
        print("Error: requests module not available")
        return []
    
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json"
    }
    
    page = 1
    per_page = 100
    alerts = []
    
    base_url = f"https://api.github.com/repos/{repo_full_name}/code-scanning/alerts"
    
    # Parse comma-separated include paths
    include_paths = []
    if include_path and include_path.strip():
        include_paths = [p.strip().lstrip('+') for p in include_path.split(',') if p.strip()]
    
    total_alerts_fetched = 0
    
    while True:
        params = {
            'state': 'open',
            'tool_name': 'CodeQL',
            'per_page': per_page,
            'page': page
        }
        
        # Add branch filter if specified
        if branch_name:
            params['ref'] = branch_name
        
        try:
            resp = requests.get(base_url, headers=headers, params=params, timeout=30)
            if resp.status_code != 200:
                print(f"GitHub API error (status {resp.status_code}): {resp.text[:300]}")
                break
                
            page_alerts = resp.json()
            if not page_alerts:
                break
                
            total_alerts_fetched += len(page_alerts)
                
            for alert in page_alerts:
                try:
                    # Extract relevant information
                    alert_data = {
                        'alert_number': alert.get('number'),
                        'rule_id': (alert.get('rule') or {}).get('id') or '',
                        'rule_name': (alert.get('rule') or {}).get('name') or '',
                        'rule_description': (alert.get('rule') or {}).get('description') or '',
                        'severity': (alert.get('rule') or {}).get('severity') or '',
                        'security_severity_level': (alert.get('rule') or {}).get('security_severity_level') or '',
                        'created_at': alert.get('created_at'),
                        'updated_at': alert.get('updated_at'),
                        'state': alert.get('state'),
                        'url': alert.get('html_url')
                    }
                    
                    # Get instance information
                    inst = alert.get('most_recent_instance') or {}
                    loc = inst.get('location') or {}
                    alert_data.update({
                        'file_path': loc.get('path') or '',
                        'start_line': loc.get('start_line'),
                        'end_line': loc.get('end_line'),
                        'start_column': loc.get('start_column'),
                        'end_column': loc.get('end_column'),
                        'category': (inst.get('category') or '').strip().lower()
                    })
                    
                    # Apply path filtering - check if file matches any of the include paths
                    path_match = True
                    if include_paths:
                        file_path = alert_data['file_path']
                        # File must match at least one of the include paths
                        path_match = any(file_path.startswith(path.rstrip('*').rstrip('/')) for path in include_paths)
                    
                    if path_match:
                        alerts.append(alert_data)
                        
                except Exception as e:
                    print(f"Warning: Skipping alert due to parsing error: {e}")
                    continue
                    
            page += 1
            # Safety check to prevent infinite loops
            if page > 100:
                break
                
        except Exception as e:
            print(f"Error fetching alerts from GitHub API (page {page}): {e}")
            break
    
    print(f"Total alerts fetched from API: {total_alerts_fetched}")
    print(f"Alerts after path filtering: {len(alerts)}")
    return alerts


def generate_codeql_scan_link(repo, branch=None, include_path=None):
    """Generate GitHub CodeQL security scanning link based on repo, branch, and path(s)"""
    base_url = f"https://github.com/{repo}/security/code-scanning"
    query = "is:open"
    
    # Only add branch filter if branch is provided and not empty
    if branch and branch.strip():
        query += f" branch:{branch.strip()}"
    
    # Add path filter(s) if include_path is provided and not empty
    if include_path and include_path.strip():
        # Parse comma-separated paths
        paths = [p.strip().lstrip('+') for p in include_path.split(',') if p.strip()]
        # Add each path to the query
        for path in paths:
            query += f" path:{path}"
    
    # URL encode the query
    encoded_query = urllib.parse.quote(query)    
    return f"{base_url}?query={encoded_query}"


def save_alerts_to_mongodb(alerts, module_name, category, scan_link, db_host, mongodb):
    """
    Save CodeQL alerts to MongoDB database.
    
    Args:
        alerts (list): List of alert data dictionaries
        module_name (str): Module name identifier
        category (str): Scan category
        scan_link (str): GitHub security scanning link
        db_host (str): Database host
        mongodb (str): Database name
    
    Returns:
        bool: True if successful, False otherwise
    """
    if not MONGODB_AVAILABLE:
        print("MongoDB functionality not available - skipping database storage")
        return False
    
    if not db_host:
        print("MongoDB host not configured - skipping database storage")
        return False
        
    try:
        # Resolve hostname to IP
        try:
            hostip = gethostbyname(db_host)
        except Exception:
            hostip = db_host  # Use as-is if resolution fails
        
        # Connect to MongoDB
        client = MongoClient(host=hostip, port=27017, serverSelectionTimeoutMS=10000)
        db = client[mongodb]
        collection = db['CODE_QL_SCAN_DATA']

        # Prepare document
        current_date = datetime.now()
        
        # Calculate summary statistics
        open_issues = len(alerts)
        
        # Create summary document
        doc = {
            'Module_Name': module_name,
            'Category': f"{module_name}_{category}",
            'open_issues': open_issues,
            'Date': current_date,
            'Scan_Link': scan_link
        }
        
        # Insert document into MongoDB
        result = collection.insert_one(doc)
        print(f"Successfully stored record to MongoDB")
        print(f"  Module: {module_name}")
        print(f"  Category: {module_name}_{category}")
        print(f"  Open Issues: {open_issues}")
        print(f"  Document ID: {result.inserted_id}")
        
        # Close connection
        client.close()
        return True
        
    except Exception as e:
        print(f"Failed to store CodeQL scan data to MongoDB: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description='Update CodeQL scan data in MongoDB database',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python update_codeQL_scan_DB.py -w /workspace -t $GITHUB_TOKEN -bn main -r myorg/myrepo -sm MyProject -sc default -incpth "src/**" -db mongodb.example.com -m codeql_metrics
        """
    )
    
    # Required arguments
    parser.add_argument('-w', '--workspace', required=True, help='Workspace directory path')
    parser.add_argument('-t', '--token', required=True, help='GitHub API token')
    parser.add_argument('-bn', '--branch_name', required=True, help='Branch name')
    parser.add_argument('-r', '--repo', required=True, help='Repository (owner/repo)')
    parser.add_argument('-sm', '--module_name', required=True, help='Module name')
    parser.add_argument('-sc', '--category', required=True, help='Scan category')
    parser.add_argument('-incpth', '--include_path', required=True, help='Include paths (comma-separated)')
    parser.add_argument('-db', '--db_host', required=True, help='Database host')
    parser.add_argument('-m', '--mongodb', required=True, help='Database name')
    
    args = parser.parse_args()
    
    print("=" * 80)
    print("CodeQL Scan Database Update")
    print("=" * 80)
    print(f"Repository: {args.repo}")
    print(f"Branch: {args.branch_name}")
    print(f"Module: {args.module_name}")
    print(f"Category: {args.category}")
    print(f"Include Path: {args.include_path}")
    print(f"Database Host: {args.db_host}")
    print(f"Database Name: {args.mongodb}")
    print("-" * 80)
    
    # Generate scan link
    scan_link = generate_codeql_scan_link(args.repo, args.branch_name, args.include_path)
    print(f"Scan Link: {scan_link}")
    print("-" * 80)
    
    # Fetch open alerts from GitHub
    print("Fetching open CodeQL alerts from GitHub...")
    alerts = fetch_open_codeql_alerts(
        repo_full_name=args.repo,
        token=args.token,
        branch_name=args.branch_name,
        include_path=args.include_path
    )
    
    if not alerts:
        print("No open CodeQL alerts found matching the specified criteria")
        # Still save to database with zero count
        alerts = []
    else:
        print(f"Found {len(alerts)} open alerts")
        
    # Save to database
    print("-" * 80)
    print("Saving to MongoDB...")
    success = save_alerts_to_mongodb(
        alerts, 
        args.module_name, 
        args.category, 
        scan_link, 
        args.db_host, 
        args.mongodb
    )
    
    print("-" * 80)
    if success:
        print("CodeQL scan data update completed successfully")
        sys.exit(0)
    else:
        print("CodeQL scan data update failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
