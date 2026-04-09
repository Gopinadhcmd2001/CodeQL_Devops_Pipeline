#!/usr/bin/env python
"""
CodeQL Scan Pipeline Script

This script orchestrates CodeQL database creation, analysis, and result processing.
It supports multiple scan types, SARIF filtering, GitHub upload, and MongoDB metrics storage.

Usage:
    python run_codeql_scan.py -w <workspace> -scans <scan_types> [options]

Example:
    python run_codeql_scan.py -w /workspace -scans default,certc -r myorg/myrepo -bn main
"""

import os
import sys
import subprocess
import argparse
import re
import json
import base64
import gzip
import shutil
import urllib.parse
import codecs
from datetime import datetime

# Import local globber module
try:
    from globber import match
except ImportError:
    print("Warning: globber module not found. Pattern matching will be limited.")
    def match(pattern, path):
        """Fallback simple matching"""
        import fnmatch
        return fnmatch.fnmatch(path, pattern)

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
        print(f"Warning: Failed to install requests - GitHub upload will be disabled. Error: {e}")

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


# Multi-status return codes (bitmask)
SCAN_FAILED = 0x01          # Infrastructure/execution failure
FAILURES_DETECTED = 0x02    # CodeQL produced findings (quality gate failure)

# Global counters
closed_alerts_filtered_count = 0
total_open_codeql_issues = 0
total_loc_scanned = 0
scan_category_details = {}


def fail(msg):
    """Print error message and exit with SCAN_FAILED code"""
    print(msg)
    sys.exit(SCAN_FAILED)


def match_path_and_rule(path, rule, patterns, default_return=True):
    """Check if path and rule match given patterns"""
    for s, fp, rp in patterns:
        if match(fp, path):
            if rule is None or match(rp, rule):
                return s
    return default_return


def parse_pattern(line):
    """Parse a pattern line into sign, file_pattern, rule_pattern"""
    sepchar = ':'
    escchar = '\\'
    file_pattern = ''
    rule_pattern = ''
    seen_separator = False
    sign = True

    uline = line
    if line:
        if line[0] == '-':
            sign = False
            uline = line[1:]
        elif line[0] == '+':
            uline = line[1:]

    i = 0
    while i < len(uline):
        c = uline[i]
        i = i + 1
        if c == sepchar:
            if seen_separator:
                raise Exception('Invalid pattern: "' + line + '" Contains more than one separator!')
            seen_separator = True
            continue
        elif c == escchar:
            nextc = uline[i] if (i < len(uline)) else None
            if nextc in ['+', '-', escchar, sepchar]:
                i = i + 1
                c = nextc
        if seen_separator:
            rule_pattern = rule_pattern + c
        else:
            file_pattern = file_pattern + c

    if not rule_pattern:
        rule_pattern = '**'

    return sign, file_pattern, rule_pattern


def is_location_included(location, result, include_patterns_list, exclude_patterns_list):
    """Check if a location should be included based on patterns"""
    path = location.get('physicalLocation', {}).get('artifactLocation', {}).get('uri', None)
    rule_id = result.get('ruleId', None)
    
    include_default = len(include_patterns_list) == 0
    if not match_path_and_rule(path, rule_id, include_patterns_list, default_return=include_default):
        return False
    
    if not match_path_and_rule(path, rule_id, exclude_patterns_list, default_return=True):
        return False
    
    return True


def filter_results(run, include_patterns_list, exclude_patterns_list):
    """Filter SARIF results based on include/exclude patterns"""
    out = []
    for result in run.get('results', []):
        locations = result.get('locations', [])
        if any(is_location_included(location, result, include_patterns_list, exclude_patterns_list)
               for location in locations):
            out.append(result)
    return out


def filter_sarif(pattern_list, input_file, output_file):
    """Filter SARIF file based on pattern list"""
    include_patterns_list, exclude_patterns_list = get_include_exclude_patterns(pattern_list)
    try:
        with open(input_file, 'r', encoding='utf-8') as file:
            sarif_data = json.load(file)
        new_runs = []
        for run in sarif_data.get('runs', []):
            new_run = dict(run)
            new_run["results"] = filter_results(run, include_patterns_list, exclude_patterns_list)
            new_runs.append(new_run)
        sarif_data['runs'] = new_runs
        with open(output_file, 'w', encoding='utf-8') as out_file:
            json.dump(sarif_data, out_file, indent=2)
        print(f"Filtered SARIF data has been written to {output_file}")
    except FileNotFoundError:
        print(f"File not found: {input_file}")
    except json.JSONDecodeError:
        print(f"Error decoding JSON from the file: {input_file}")
    except Exception as e:
        print(f"An error occurred: {e}")


def upload_sarif_to_git(sarif_file):
    """Upload SARIF file to GitHub Code Scanning API"""
    if not REQUESTS_AVAILABLE:
        print("Skipping SARIF upload - requests module not available")
        return
    
    if not args.dreviewtoken or not args.scan_repo:
        print("Skipping SARIF upload - token or repo not provided")
        return
    
    token = args.dreviewtoken
    ref = 'refs/heads/' + args.branch_name
    directory_path = os.path.dirname(sarif_file)
    sarif_file_name = os.path.basename(sarif_file).split('.sarif')[0]
    zipped_sarif_file = os.path.join(directory_path, sarif_file_name + "_sarif_zipped")
    sarif_file_to_upload = os.path.join(directory_path, sarif_file_name + "_sarif_upload")
    
    # Compress and encode SARIF
    with open(sarif_file, 'rb') as f_in, gzip.open(zipped_sarif_file, 'wb') as f_out:
        f_out.writelines(f_in)
    
    with open(zipped_sarif_file, 'rb') as file:
        print("SARIF file zipped: " + zipped_sarif_file)
        file_data = file.read()
        base64_data = base64.b64encode(file_data)
    
    html_body_dict = {
        "commit_sha": get_commit_sha(),
        "ref": ref,
        "sarif": base64_data.decode('utf-8')
    }
    html_body = json.dumps(html_body_dict)
    
    with open(sarif_file_to_upload, "w") as upload_file:
        print("SARIF file to upload: " + sarif_file_to_upload)
        upload_file.write(html_body)
    
    upload_repo = f"https://api.github.com/repos/{args.scan_repo}/code-scanning/sarifs"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "Content-Type": "application/json"
    }
    
    try:
        with open(sarif_file_to_upload, 'r') as f:
            response = requests.post(upload_repo, headers=headers, data=f.read(), timeout=60)
        print(f"SARIF upload response: {response.status_code}")
        if response.status_code not in [200, 201, 202]:
            print(f"Upload error: {response.text[:500]}")
    except Exception as e:
        print(f"SARIF upload failed: {e}")


def generate_codeql_scan_link(repo, branch=None, include_path=None):
    """Generate GitHub CodeQL security scanning link"""
    base_url = f"https://github.com/{repo}/security/code-scanning"
    query = "is:open"
    
    if branch and branch.strip():
        query += f" branch:{branch.strip()}"
    
    if include_path and include_path.strip():
        paths = [p.strip().lstrip('+') for p in include_path.split(',') if p.strip()]
        for path in paths:
            query += f" path:{path}"
    
    encoded_query = urllib.parse.quote(query)    
    return f"{base_url}?query={encoded_query}"


def get_commit_sha():
    """Get current commit SHA from git"""
    commit_sha = ""
    try:
        process = subprocess.Popen(
            "git rev-parse HEAD", 
            stdout=subprocess.PIPE, 
            stderr=subprocess.PIPE, 
            shell=True,
            cwd=os.path.join(args.workspace, args.repo_src_path), 
            text=True
        )
        output, error = process.communicate()
        if error:
            print("Error getting commit SHA: " + error.strip())
        else:
            commit_sha = output.strip()
            print(f"Commit SHA: {commit_sha}")
    except Exception as e:
        print(f"Failed to get commit SHA: {e}")
    return commit_sha


def run_default_scan(database_path, codeQL_exe_path, scan_type):
    """Run default CodeQL scan"""
    print("***** Database Analysis Started - Default Scan *****")
    sys.stdout.flush()
    
    sarif_category = f"{args.module_name}_{scan_type}"
    sarif_file_name = f"{sarif_category}.sarif"
    sarif_file = os.path.join(database_path, sarif_file_name)
    print(f"[{sarif_category}] SARIF file path: {sarif_file}")
    
    cmd = f'{codeQL_exe_path} database analyze "{database_path}"'
    
    if args.complier_type.upper() == "XTENSA":
        if os.path.isabs(args.scanfilename):
            cmd += f' {args.scanfilename}'
        else:
            cmd += f' codeql/cpp-queries:codeql-suites/{args.scanfilename}'
        cmd += " --download"
    else:
        cmd += f' {args.scanfilename}'
    
    cmd += f' --format=sarifv2.1.0 --output={sarif_file} -j 0 --ram=40000'
    cmd += f' --sarif-category={sarif_category}'
    
    print(f"[{sarif_category}] Analysis command: {cmd}")
    ret = subprocess.call(cmd, shell=True)
    
    if ret != 0:
        print(f"[{sarif_category}] ***** Database Analysis failed *****")
        sys.stdout.flush()
        return SCAN_FAILED
    
    flags = filter_and_upload(database_path, sarif_file, sarif_category)
    write_scan_details()
    return flags


def run_certc_scan(database_path, codeQL_exe_path, scan_type):
    """Run CERT-C CodeQL scan"""
    print("***** Database Analysis Started - CERT-C Scan *****")
    sys.stdout.flush()
    
    cmd = f'{codeQL_exe_path} pack download codeql/cert-c-coding-standards@latest'
    ret = subprocess.call(cmd, shell=True)
    if ret != 0:
        print("***** CERT-C pack download failed *****")
    
    sarif_category = f"{args.module_name}_{scan_type}"
    sarif_file_name = f"{sarif_category}.sarif"
    sarif_file = os.path.join(database_path, sarif_file_name)
    print(f"[{sarif_category}] SARIF file path: {sarif_file}")
    
    cmd = f'{codeQL_exe_path} database analyze "{database_path}" codeql/cert-c-coding-standards@latest'
    cmd += f' --format=sarifv2.1.0 --output={sarif_file} -j 0 --ram=40000'
    cmd += f' --sarif-category={sarif_category}'
    
    print(f"[{sarif_category}] Analysis command: {cmd}")
    ret = subprocess.call(cmd, shell=True)
    
    if ret != 0:
        print(f"[{sarif_category}] ***** Database Analysis failed *****")
        sys.stdout.flush()
        return SCAN_FAILED
    
    flags = filter_and_upload(database_path, sarif_file, sarif_category)
    write_scan_details()
    return flags


def codeQL_Scan():
    """Main CodeQL scan orchestration"""
    flags = 0
    codeQL_home_path = os.path.join(args.workspace, "codeql-home")
    database_path = os.path.join(codeQL_home_path, "databases", args.module_name)
    print(f"CodeQL DB path: {database_path}")
    
    is_fw_build = args.complier_type.upper() == "XTENSA"
    
    # Clean existing database
    if os.path.exists(database_path):
        try:
            shutil.rmtree(database_path)
        except OSError as e:
            print(f"Error cleaning database folder: {e.filename} - {e.strerror}")
            print("***** Failed to clean up databases folder *****")
            sys.stdout.flush()
            return SCAN_FAILED

    # Create database directory
    if not os.path.exists(database_path):
        os.makedirs(database_path)

    src = os.path.join(args.workspace, args.repo_src_path)
    make_path = os.path.join(args.workspace, args.make_path)
    
    # Determine CodeQL executable path
    if sys.platform == 'win32':
        codeQL_exe_path = os.path.join(codeQL_home_path, "codeql", "codeql.exe")
    else:
        codeQL_exe_path = os.path.join(codeQL_home_path, "codeql", "codeql")
    
    # Database creation command
    cmd = f'{codeQL_exe_path} database create "{database_path}"'
    cmd += f' -l=cpp -s={src} --working-dir={make_path}'
    cmd += ' -J-Xmx8192M --overwrite'
    
    if is_fw_build:
        cmd += ' --build-mode=none'
    else:
        if not args.build_cmd:
            print("No build command provided")
            return SCAN_FAILED
        
        build_cmd = ""
        build_cmd_list = args.build_cmd.split(",")
        
        for each_cmd in build_cmd_list:
            build_cmd += each_cmd.strip() + "\n"
        
        print(f"Build command: {build_cmd}")
        
        # Create build script
        if sys.platform == 'win32':
            build_cmd_path = os.path.join(make_path, "build.cmd")
            with open(build_cmd_path, "w") as f:
                f.write("@echo off\n")
                f.write("echo --- Starting build ---\n")
                f.write(build_cmd)
                f.write("echo --- Build complete ---\n")
        else:
            build_cmd_path = os.path.join(make_path, "build.sh")
            with open(build_cmd_path, "w") as f:
                f.write("#!/bin/bash\n")
                f.write("echo '--- Starting build ---'\n")
                f.write(build_cmd)
                f.write("echo '--- Build complete ---'\n")
            os.chmod(build_cmd_path, 0o755)
        
        cmd += f' -c "{build_cmd_path}"'
    
    print(f"Database creation command: {cmd}")
    ret = subprocess.call(cmd, shell=True, cwd=make_path)
    
    if ret != 0:
        print("***** Database creation failed *****")
        return SCAN_FAILED
    
    # Run scans
    scans = args.scan_types.split(",")
    for scan_type in scans:
        scan_type = scan_type.strip()
        if scan_type.upper() == "CERTC":
            flags |= run_certc_scan(database_path, codeQL_exe_path, scan_type)
        else:
            flags |= run_default_scan(database_path, codeQL_exe_path, scan_type)
    
    # Get LOC scanned
    if args.loc_ql_file_loc:
        if is_fw_build:
            cmd = f'{codeQL_exe_path} pack download codeql/cpp-queries@latest'
            subprocess.call(cmd, shell=True)
        get_LOC_Scanned(database_path, codeQL_exe_path, args.loc_ql_file_loc)
    
    return flags


def filter_and_upload(database_path, sarif_file, sarif_category):
    """Filter SARIF results and upload to GitHub"""
    flags = 0
    pattern_list = get_pattern_list()
    
    if pattern_list:
        org_sarif_file_name = os.path.basename(sarif_file)
        filtered_sarif_file_name = org_sarif_file_name.split('.sarif')[0] + "_filtered.sarif"
        filtered_sarif_file = os.path.join(database_path, filtered_sarif_file_name)
        filter_sarif(pattern_list, sarif_file, filtered_sarif_file)
        sarif_file = filtered_sarif_file
    
    print(f"[{sarif_category}] Filtered SARIF file: {sarif_file}")
    pattern_filtered_for_upload = sarif_file
    sarif_file_for_failure_detection = pattern_filtered_for_upload
    closed_count = 0
    
    # Filter closed alerts
    try:
        if args.scan_repo and args.dreviewtoken and REQUESTS_AVAILABLE:
            print(f"[{sarif_category}] Fetching closed alerts...")
            closed_alert_keys = fetch_closed_codeql_alert_keys(
                args.scan_repo, 
                args.dreviewtoken, 
                sarif_category, 
                branch_name=args.branch_name
            )
            print(f"[{sarif_category}] Found {len(closed_alert_keys)} closed alert keys")
            
            if closed_alert_keys:
                open_only_sarif, closed_sarif, closed_count = split_closed_alerts_sarif(
                    pattern_filtered_for_upload, 
                    closed_alert_keys
                )
                if closed_sarif:
                    print(f"[{sarif_category}] Closed results written to: {closed_sarif}")
                print(f"[{sarif_category}] Closed alerts filtered: {closed_count}")
                
                global closed_alerts_filtered_count
                closed_alerts_filtered_count = closed_count
                sarif_file_for_failure_detection = open_only_sarif or pattern_filtered_for_upload
            else:
                open_only_sarif = None
                print(f"[{sarif_category}] No closed alerts found")
        else:
            print(f"[{sarif_category}] Skipping closed alert filtering")
            open_only_sarif = None
    except Exception as e:
        print(f"[{sarif_category}] Warning: Failed to filter closed alerts: {e}")
        open_only_sarif = None
        closed_count = 0
    
    # Analyze results for failures
    try:
        with codecs.open(sarif_file_for_failure_detection, 'r', encoding="utf-8", errors="replace") as res:
            data = json.load(res)
            runs = data.get('runs') or []
            total_results = 0
            for r in runs:
                total_results += len(r.get('results') or [])
            
            print(f"[{sarif_category}] Open issues after filtering: {total_results}")
            
            if total_results > 0:
                print(f"[{sarif_category}] ***** CodeQL Scan detected failures *****")
                flags |= FAILURES_DETECTED
                global total_open_codeql_issues
                total_open_codeql_issues = total_results
            else:
                print(f"[{sarif_category}] No open CodeQL issues detected")
    except Exception as e:
        print(f"[{sarif_category}] Error reading SARIF file: {e}")
        flags |= SCAN_FAILED
        total_results = 0

    scan_category_details[sarif_category] = {
        'open_issues': total_results,
        'closed_filtered': closed_count
    }
    
    upload_sarif_to_git(pattern_filtered_for_upload)
    return flags


def get_LOC_Scanned(database_path, codeQL_exe_path, loc_ql_file_name):
    """Get lines of code scanned"""
    print("***** Analyzing lines of code scanned *****")
    bqrs_file_path = os.path.join(database_path, f"{args.module_name}.bqrs")
    sys.stdout.flush()
    
    # Find LOC query file
    loc_ql_file_path = ""
    search_dirs = [
        os.path.expanduser("~/.codeql/packs"),
        os.path.expanduser("~/.codeql/packages"),
        os.path.join(args.workspace, "codeql-home", "codeql", "packs"),
        os.path.join(args.workspace, "codeql-home", "codeql", "qlpacks"),
    ]
    
    for base_dir in search_dirs:
        if base_dir and os.path.isdir(base_dir):
            for root, dirs, files in os.walk(base_dir):
                if loc_ql_file_name in files:
                    loc_ql_file_path = os.path.join(root, loc_ql_file_name)
                    print(f"Found LOC query at: {loc_ql_file_path}")
                    break
            if loc_ql_file_path:
                break
    
    if not loc_ql_file_path:
        print(f"LOC query file not found: {loc_ql_file_name}")
        return
    
    cmd = f'{codeQL_exe_path} query run --database {database_path} --output {bqrs_file_path} {loc_ql_file_path}'
    print(f"LOC query command: {cmd}")
    ret = subprocess.call(cmd, shell=True)
    
    global total_loc_scanned
    if ret == 0:
        loc_out_path = os.path.join(database_path, f"{args.module_name}.json")
        cmd = f'{codeQL_exe_path} bqrs decode {bqrs_file_path} --format=json --output {loc_out_path}'
        print(f"LOC decode command: {cmd}")
        ret = subprocess.call(cmd, shell=True)
        if ret == 0:
            total_loc_scanned = filter_loc(loc_out_path)
    
    write_scan_details()
    
    if ret != 0:
        print("LOC analysis failed")


def filter_loc(file_path):
    """Filter and sum lines of code based on patterns"""
    total_loc = 0
    pattern_list = get_pattern_list()
    include_patterns_list, exclude_patterns_list = get_include_exclude_patterns(pattern_list)
    
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            loc_dat = json.load(file)
            
            for tuple_item in loc_dat.get("#select", {}).get("tuples", []):
                location = tuple_item[0].get("label", "")
                scanned_lines = tuple_item[1]
                rule_id = None
                
                include_default = len(include_patterns_list) == 0
                if not match_path_and_rule(location, rule_id, include_patterns_list, default_return=include_default):
                    continue
                
                if not match_path_and_rule(location, rule_id, exclude_patterns_list, default_return=True):
                    continue
                
                total_loc += scanned_lines
    except Exception as e:
        print(f"Error filtering LOC: {e}")
    
    return total_loc


def save_scan_data_to_mongodb():
    """Save CodeQL scan data to MongoDB"""
    if not MONGODB_AVAILABLE:
        print("MongoDB not available - skipping database storage")
        return
    
    if not args.mongodb_host:
        print("MongoDB host not configured - skipping database storage")
        return
    
    try:
        connection_string = f"mongodb://{args.mongodb_host}:27017/"
        client = MongoClient(connection_string, serverSelectionTimeoutMS=10000)
        
        db = client[args.mongodb_name]
        collection = db['CODE_QL_SCAN_DATA']
        
        current_date = datetime.now()
        documents = []
        
        scan_link = generate_codeql_scan_link(args.scan_repo, args.branch_name, args.include_path) if args.scan_repo else ""
        print(f"CodeQL Scan Link: {scan_link}")
        
        for category in scan_category_details.keys():
            det = scan_category_details[category]
            doc = {
                'Module_Name': args.module_name,
                'Category': category,
                'open_issues': det.get('open_issues', 0),
                'Date': current_date,
                'Scan_Link': scan_link
            }
            documents.append(doc)
        
        if documents:
            result = collection.insert_many(documents)
            print(f"Stored {len(documents)} records to MongoDB")
        else:
            print("No scan data to store")
        
        client.close()
    except Exception as e:
        print(f"Failed to store data to MongoDB: {e}")


def write_scan_details():
    """Write scan details summary file"""
    scan_details_path = os.path.join(args.workspace, f"{args.module_name}_ScanDetails.txt")
    
    try:
        with open(scan_details_path, "w", encoding="utf-8") as f:
            aggregate_open = 0
            aggregate_closed = 0
            
            for category in sorted(scan_category_details.keys()):
                det = scan_category_details[category]
                aggregate_open += det.get('open_issues', 0)
                aggregate_closed += det.get('closed_filtered', 0)
            
            f.write("Aggregates:\n")
            f.write(f"  Aggregate Open Issues: {aggregate_open}\n")
            f.write(f"  Aggregate Closed Filtered: {aggregate_closed}\n")
            f.write(f"\n  Lines of Code Scanned: {total_loc_scanned}\n\n")
            
            for category in sorted(scan_category_details.keys()):
                det = scan_category_details[category]
                f.write(f"Category: {category}\n")
                f.write(f"  Open Issues: {det.get('open_issues', 0)}\n")
                f.write(f"  Closed Filtered: {det.get('closed_filtered', 0)}\n\n")
        
        print(f"Wrote scan details to {scan_details_path}")
    except Exception as e:
        print(f"Failed to write scan details: {e}")


def get_pattern_list():
    """Get include/exclude pattern list from arguments"""
    pattern_list = []
    if args.exclude_path:
        for exclude_path in args.exclude_path.split(','):
            pattern_list.append("-" + exclude_path.strip())
    if args.include_path:
        for include_path in args.include_path.split(','):
            pattern_list.append("+" + include_path.strip())
    return pattern_list


def get_include_exclude_patterns(pattern_list, split_lines=False):
    """Parse pattern list into include and exclude patterns"""
    if split_lines:
        tmp = []
        for p in pattern_list:
            tmp.extend(re.split(r'\r?\n', p))
        pattern_list = tmp

    pattern_list = [parse_pattern(p) for p in pattern_list if p]
    include_patterns_list = []
    exclude_patterns_list = []
    
    print('Patterns:')
    for s, fp, rp in pattern_list:
        if s:
            include_patterns_list.append((s, fp, rp))
            print(f'  Include: {fp} (rules: {rp})')
        else:
            exclude_patterns_list.append((s, fp, rp))
            print(f'  Exclude: {fp} (rules: {rp})')

    return include_patterns_list, exclude_patterns_list


# ---------------- Closed Alert Filtering ----------------

def fetch_closed_codeql_alert_keys(repo_full_name, token, expected_category=None, branch_name=None):
    """Fetch closed/dismissed CodeQL alerts from GitHub"""
    if not REQUESTS_AVAILABLE:
        return set()
    
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json"
    }
    
    per_page = 100
    closed_keys = set()
    expected_norm = (expected_category or '').strip().lower()
    
    base_url = f"https://api.github.com/repos/{repo_full_name}/code-scanning/alerts"
    
    # Fetch both closed and dismissed alerts
    for state in ['closed', 'dismissed']:
        page = 1
        while True:
            params = {
                'state': state,
                'tool_name': 'CodeQL',
                'per_page': per_page,
                'page': page
            }
            if branch_name:
                params['ref'] = branch_name
            
            try:
                resp = requests.get(base_url, headers=headers, params=params, timeout=30)
                if resp.status_code != 200:
                    print(f"GitHub API error ({resp.status_code}): {resp.text[:300]}")
                    break
                
                alerts = resp.json()
                if not alerts:
                    break
                
                for alert in alerts:
                    try:
                        rule_id = (alert.get('rule') or {}).get('id') or ''
                        inst = alert.get('most_recent_instance') or {}
                        loc = inst.get('location') or {}
                        path = loc.get('path') or ''
                        start_line = loc.get('start_line')
                        alert_cat = (inst.get('category') or '').strip().lower()
                        
                        # Category filtering
                        category_match = False
                        if not expected_norm:
                            category_match = True
                        elif alert_cat == expected_norm:
                            category_match = True
                        elif expected_norm in alert_cat or alert_cat in expected_norm:
                            category_match = True
                        
                        if category_match and rule_id:
                            path_norm = path.replace('\\', '/').lstrip('/')
                            if path_norm:
                                if start_line:
                                    closed_keys.add(f"{rule_id}|{path_norm}|{start_line}")
                                closed_keys.add(f"{rule_id}|{path_norm}")
                            else:
                                closed_keys.add(rule_id)
                    except Exception:
                        pass
                
                page += 1
                if page > 100:
                    break
            except Exception as e:
                print(f"Error fetching alerts: {e}")
                break
    
    return closed_keys


def result_matches_closed(result, closed_keys):
    """Check if a result matches any closed alert key"""
    rule_id = result.get('ruleId') or ''
    if not rule_id:
        return False
    
    if rule_id in closed_keys:
        return True
    
    for loc in result.get('locations', []) or []:
        phys = loc.get('physicalLocation') or {}
        art = phys.get('artifactLocation') or {}
        uri = art.get('uri') or ''
        uri_norm = uri.replace('\\', '/').lstrip('/')
        region = phys.get('region') or {}
        start_line = region.get('startLine')
        
        if uri_norm:
            if start_line:
                if f"{rule_id}|{uri_norm}|{start_line}" in closed_keys:
                    return True
            if f"{rule_id}|{uri_norm}" in closed_keys:
                return True
    
    return False


def split_closed_alerts_sarif(sarif_file, closed_keys):
    """Split SARIF into open-only and closed-only files"""
    try:
        with open(sarif_file, 'r', encoding='utf-8', errors='replace') as f:
            sarif_data = json.load(f)
    except Exception as e:
        print(f"Unable to read SARIF: {e}")
        return None, None, 0

    total_closed = 0
    closed_data = {k: v for k, v in sarif_data.items() if k != 'runs'}
    closed_data['runs'] = []
    open_data = {k: v for k, v in sarif_data.items() if k != 'runs'}
    open_data['runs'] = []

    for run in sarif_data.get('runs', []):
        open_results = []
        closed_results = []
        
        for res in run.get('results') or []:
            if result_matches_closed(res, closed_keys):
                closed_results.append(res)
            else:
                open_results.append(res)
        
        if closed_results:
            closed_run = dict(run)
            closed_run['results'] = closed_results
            closed_data['runs'].append(closed_run)
            total_closed += len(closed_results)
        
        if open_results:
            open_run = dict(run)
            open_run['results'] = open_results
            open_data['runs'].append(open_run)

    if total_closed == 0:
        return None, None, 0

    base = sarif_file.rsplit('.sarif', 1)[0]
    open_path = base + '_closed_filtered.sarif'
    closed_path = base + '_closed.sarif'
    
    try:
        with open(open_path, 'w', encoding='utf-8') as fo:
            json.dump(open_data, fo, indent=2)
        print(f"Wrote open-only SARIF: {open_path}")
    except Exception as e:
        print(f"Failed to write open SARIF: {e}")
        open_path = None
    
    try:
        with open(closed_path, 'w', encoding='utf-8') as fc:
            json.dump(closed_data, fc, indent=2)
        print(f"Wrote closed-only SARIF: {closed_path}")
    except Exception as e:
        print(f"Failed to write closed SARIF: {e}")
        closed_path = None
    
    return open_path, closed_path, total_closed


# ---------------- Main Entry Point ----------------

if __name__ == "__main__":
    print(f"Python version: {sys.version}")
    
    parser = argparse.ArgumentParser(description="CodeQL Scan Pipeline")
    parser.add_argument("-w", "--workspace", required=True, help="Workspace directory path")
    parser.add_argument("-s", "--scanfilename", default='cpp-security-and-quality.qls', help="CodeQL query suite file")
    parser.add_argument("-t", "--dreviewtoken", default='', help="GitHub API token")
    parser.add_argument("-sp", "--repo_src_path", default='', help="Source repo path relative to workspace")
    parser.add_argument("-m", "--make_path", default='', help="Build directory path")
    parser.add_argument("-bn", "--branch_name", default='', help="Git branch name")
    parser.add_argument("-r", "--scan_repo", default='', help="GitHub repo (owner/repo format)")
    parser.add_argument("-sm", "--module_name", default='', help="Module/scan name identifier")
    parser.add_argument("-expth", "--exclude_path", default='', help="Paths to exclude (comma-separated)")
    parser.add_argument("-incpth", "--include_path", default='', help="Paths to include (comma-separated)")
    parser.add_argument("-bldcmd", "--build_cmd", default='', help="Build command (comma-separated for line breaks)")
    parser.add_argument("-scans", "--scan_types", required=True, help="Scan types: default, certc")
    parser.add_argument("-cmp", "--complier_type", default='REGULAR', help="Compiler type (REGULAR or XTENSA)")
    parser.add_argument("-locf", "--loc_ql_file_loc", default='', help="LOC query file name")
    parser.add_argument("-cmkf", "--cmake_folder_name", default='cmake-3.28.3-windows-x86_64', help="CMake folder name")
    parser.add_argument("-dbhost", "--mongodb_host", default='', help="MongoDB host")
    parser.add_argument("-dbname", "--mongodb_name", default='codeql_metrics', help="MongoDB database name")
    
    args = parser.parse_args()
    
    print("=" * 60)
    print(f"SCANNING MODULE: {args.module_name}")
    print("=" * 60)
    sys.stdout.flush()
    
    return_code = codeQL_Scan()
    
    if return_code & SCAN_FAILED:
        print(f"ERROR: Scan infrastructure failed for {args.module_name}")
    if return_code & FAILURES_DETECTED:
        print(f"NOTICE: CodeQL found issues in {args.module_name}")
    
    # Save to MongoDB
    print("***** Saving scan data to MongoDB *****")
    save_scan_data_to_mongodb()
    
    sys.exit(return_code)
