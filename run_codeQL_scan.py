#!/usr/bin/env python

import os
import sys
import subprocess
import argparse
import re
import socket
import json
import base64
import requests
import gzip
import shutil
import urllib.parse
from globber import match
import codecs
from datetime import datetime

# Optional MongoDB import - auto-install if not available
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

# Get the current directory
current_dir = os.path.dirname(os.path.abspath(__file__))

# Get the parent directory
parent_dir = os.path.abspath(os.path.join(current_dir, os.pardir))

# Add the parent directory to the Python path
sys.path.insert(0, parent_dir)

import jenkins_windows_utils

# Multi-status return codes (bitmask)
# SCAN_FAILED: infrastructure / execution failure (non-zero tool exit, I/O issues, etc.)
# FAILURES_DETECTED: CodeQL produced findings (runs[0].results not empty) – treat as quality gate failure but scan succeeded.
SCAN_FAILED = 0x01
FAILURES_DETECTED = 0x02

# Global counter for number of closed CodeQL alerts filtered out
closed_alerts_filtered_count = 0
# Global counter for total open issues (post closed filtering)
total_open_codeql_issues = 0
# Global total lines of code scanned
total_loc_scanned = 0
# Per-category scan details: { category: { open_issues:int, closed_filtered:int, pattern_filtered_sarif:str, open_only_sarif:str|None, closed_only_sarif:str|None } }
scan_category_details = {}


def fail(msg):
    print(msg)
    sys.exit(SCAN_FAILED)


def match_path_and_rule(path, rule, patterns, default_return=True):
    for s, fp, rp in patterns:
        if match(fp, path):
            if rule is None or match(rp, rule):
                return s
    return default_return


def parse_pattern(line):
    sepchar = ':'
    escchar = '\\'
    file_pattern = ''
    rule_pattern = ''
    seen_separator = False
    sign = True

    # inclusion or exclusion pattern?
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
    path = location.get('physicalLocation', {}).get('artifactLocation', {}).get('uri', None)
    rule_id = result.get('ruleId', None)
    
    # For include patterns: default to False (exclude everything not explicitly included)
    # If include_patterns_list is empty, default to True (include everything)
    include_default = len(include_patterns_list) == 0
    if not match_path_and_rule(path, rule_id, include_patterns_list, default_return=include_default):
        return False
    
    # For exclude patterns: default to True (don't exclude if no pattern matches)
    # Returns False if path matches an exclude pattern
    if not match_path_and_rule(path, rule_id, exclude_patterns_list, default_return=True):
        return False
    
    return True


def filter_results(run, include_patterns_list, exclude_patterns_list):
    results = run.get("results") or []
    out = []
    # Iterate over each result in the run
    for result in run.get('results', []):
        locations = result.get('locations', [])
        if any(is_location_included(location, result, include_patterns_list, exclude_patterns_list)
               for location in locations):
            out.append(result)

    return out


def filter_sarif(pattern_list, input_file, output_file):
    include_patterns_list, exclude_patterns_list = get_include_exclude_patterns(pattern_list)
    try:
        with open(input_file, 'r', encoding='utf-8') as file:
            sarif_data = json.load(file)
        new_runs = []
        # Iterate over each run in the SARIF file
        for run in sarif_data.get('runs', []):
            new_run = dict(run)  # Create a shallow copy of the run
            new_run["results"] = filter_results(run, include_patterns_list, exclude_patterns_list)
            new_runs.append(new_run)
        sarif_data['runs'] = new_runs
        # Write the filtered SARIF data to the output file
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
    token = args.dreviewtoken
    ref = 'refs/heads/' + args.branch_name
    directory_path = os.path.dirname(sarif_file)
    sarif_file_name = os.path.basename(sarif_file).split('.sarif')[0]
    zipped_sarif_file = os.path.join(directory_path, sarif_file_name + "_sarif_zipped")
    sarif_file_to_upload = os.path.join(directory_path, sarif_file_name + "_sarif_upload")
    # Need to zip and encode to base64 for file size greater than 512KB
    with open(sarif_file, 'rb') as f_in, gzip.open(zipped_sarif_file, 'wb') as f_out:
        f_out.writelines(f_in)
    # Open the gzipped file in binary mode convert the file to base 64 encoded
    with open(zipped_sarif_file, 'rb') as file:
        print("sarif file zipped: " + zipped_sarif_file)
        # Read the file
        file_data = file.read()
        # Encode the file's data to base64
        base64_data = base64.b64encode(file_data)
    # Construct the payload as a Python dictionary
    html_body_dict = {
        "commit_sha": get_commit_sha(),
        "ref": ref,
        "sarif": base64_data.decode('utf-8')
    }
    # Convert to JSON string
    html_body = json.dumps(html_body_dict)
    with open(sarif_file_to_upload, "w") as upload_file:
        print("sarif file to upload: " + sarif_file_to_upload)
        # Write bytes to file
        upload_file.write(html_body)
    command = ""
    upload_repo = "\"https://api.github.com/repos/" + args.scan_repo + "/code-scanning/sarifs\""
    command = (
            "curl -L -X POST -H \"Authorization: Bearer " + token + "\""
            + " -H \"Accept: application/vnd.github.v3+json\""
            + " -H \"Content-Type: application/json\""
            + " " + upload_repo
            + " -d @" + sarif_file_to_upload
    )

    print("Upload command :" + command)
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True,
                               cwd=r"{}".format(directory_path))

    # Get the output and error message
    output, error = process.communicate()
    print("Error : " + error.decode())
    print("Sarif file upload Output :" + output.decode())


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


def get_commit_sha():
    # get the sha
    commit_sha = ""
    process = subprocess.Popen("git rev-parse HEAD", stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True,
                               cwd=os.path.join(args.workspace, args.repo_src_path), text=True)
    # Get the output and error message
    output, error = process.communicate()

    if error:
        print("Error: " + error.strip())
    else:
        commit_sha = output.strip()
        print(f"Commit SHA for repo: {args.scan_repo} sarif upload: {commit_sha}")

    return commit_sha


def run_default_scan(database_path, codeQL_exe_path, scan_type):
    # Database analysis Regular scan:
    print("***** Database Analysis Started - Default Scan*****")
    sys.stdout.flush()
    sarif_category = f"{args.module_name}_{scan_type}"
    # create default scan sarif file
    sarif_file_name = "{}.sarif".format(sarif_category)
    sarif_file = os.path.join(database_path, sarif_file_name)
    print(f"[{sarif_category}] Default Scan Sarif file path {sarif_file}")
    cmd = codeQL_exe_path + " database analyze " + "\"" + database_path 
    if args.complier_type.upper() == "XTENSA":
        # Check if scanfilename is an absolute path
        if os.path.isabs(args.scanfilename):
            # Use the absolute path directly
            cmd += "\" " + args.scanfilename
        else:
            # Use package reference for relative paths
            cmd += "\" " + "codeql/cpp-queries:codeql-suites/" + args.scanfilename
        cmd += " --download"
    else:
        cmd += "\" " + args.scanfilename
    cmd += " --format=sarifv2.1.0 --output=" + sarif_file + " -j 0 " + "--ram=40000"
    
    cmd += " --sarif-category=" + sarif_category
    print(f"[{sarif_category}] Database analysis cmd for Default scan {cmd}")
    ret = subprocess.call(cmd)
    if ret != 0:
        print(f"[{sarif_category}] ***** Database Analysis failed for Default Scan*****")
        sys.stdout.flush()
        return SCAN_FAILED
    flags = filter_and_upload(database_path, sarif_file, sarif_category)
    # Persist/update scan details file after this scan
    write_scan_details()
    return flags


def run_certc_scan(database_path, codeQL_exe_path, scan_type):
    print("***** Database Analysis Started - Cert C Scan*****")
    sys.stdout.flush()
    cmd = codeQL_exe_path + " pack download codeql/cert-c-coding-standards@latest"
    ret = subprocess.call(cmd)
    if ret != 0:
        print("***** Cert C pack download failed *****")
    sarif_category = f"{args.module_name}_{scan_type}"
    # create cetrC scan sarif file
    sarif_file_name = "{}.sarif".format(sarif_category)
    sarif_file = os.path.join(database_path, sarif_file_name)
    print(f"[{sarif_category}] CertC Scan Sarif file path {sarif_file}")
    cmd = codeQL_exe_path + " database analyze " + "\"" + database_path + "\" " + "codeql/cert-c-coding-standards" \
                                                                                  "@latest "
    cmd += " --format=sarifv2.1.0 --output=" + sarif_file + " -j 0 " + "--ram=40000"
    cmd += " --sarif-category=" + sarif_category
    print(f"[{sarif_category}] Database analysis cmd for CertC scan {cmd}")
    ret = subprocess.call(cmd)
    if ret != 0:
        print(f"[{sarif_category}] ***** Database Analysis failed for Cert C Scan*****")
        sys.stdout.flush()
        return SCAN_FAILED
    flags = filter_and_upload(database_path, sarif_file, sarif_category)
    write_scan_details()
    return flags


def codeQL_Scan():
    flags = 0
    codeQL_home_path = os.path.join(args.workspace, "codeql-home")
    database_path = os.path.join(codeQL_home_path, "databases", args.module_name)
    print("CodeQL DB path " + database_path)
    is_fw_build =  args.complier_type.upper() == "XTENSA"
    # Clean the codeql folder to new database
    if os.path.exists(database_path):
        # add try catch to remove the folder
        try:
            shutil.rmtree(database_path)
        except OSError as e:
            print("Error: %s - %s." % (e.filename, e.strerror))
            print("***** Failed to clean up databases folder *****")
            sys.stdout.flush()
            return SCAN_FAILED

    # Create the databases folder for CodeQL new database storage
    if not os.path.exists(database_path):
        os.makedirs(database_path)

    src = os.path.join(args.workspace, args.repo_src_path)
    make_path = os.path.join(args.workspace, args.make_path)
    # Database creation
    codeQL_exe_path = os.path.join(codeQL_home_path + "\\codeql\\codeql.exe")
    cmd = codeQL_exe_path + " database create"
    cmd += " " + "\"" + database_path + "\""
    cmd += " -l=cpp"
    cmd += " -s=" + src
    cmd += " --working-dir=" + make_path
    cmd += " -J-Xmx8192M"
    cmd += " --overwrite"
    if is_fw_build:
        cmd += " --build-mode=none" #no build
    else:    # create build_cmd
        if not args.build_cmd:
            print("No build command provided")
            return SCAN_FAILED
        build_cmd = ""
        # Get the DK_ROOT environment variable
        dk_root = os.environ.get('DK_ROOT')
        # Join the path using the configurable cmake_folder_name parameter
        cmake_folder = args.cmake_folder_name
        cmake_path = os.path.join(dk_root, "cmake", cmake_folder, "bin", "cmake.exe")
        make_bin_path = os.path.join(dk_root, "bin", "make.exe")
        # build these paths dynamically, always escape:
        make_bin_path = make_bin_path.replace("\\", r"\\")
        cmake_path = cmake_path.replace("\\", r"\\")
        build_cmd_list = args.build_cmd.split(",")
        # Replace 'make' and 'cmake' with make_path
        # Use regular expressions to replace 'make' and 'cmake' as whole words
        # \b works for word boundaries, but we need to exclude cases where "-" is adjacent
        pattern = r'(?<![A-Za-z0-9-])make(?![A-Za-z0-9-])'
        build_cmd_list = [
            re.sub(pattern, lambda m: make_bin_path, each_cmd) for each_cmd in build_cmd_list
        ]
        pattern = r'(?<![A-Za-z0-9-])cmake(?![A-Za-z0-9-])'
        build_cmd_list = [
            re.sub(r'\bcmake\b', lambda m: cmake_path, each_cmd) for each_cmd in build_cmd_list
        ]
        for each_cmd in build_cmd_list:
            if re.search(r'\bmake\b', each_cmd):
                # If 'make' is found, prepend the make_path
                each_cmd = each_cmd.format(make_path)
            build_cmd += each_cmd.strip() + "\n"
        print("Build command used : " + build_cmd)
        # Create a .bat file with the build command
        build_cmd_path = os.path.join(make_path, "build.cmd")
        with open(build_cmd_path, "w") as f:
            f.write("@echo off\n")
            f.write("echo --- Starting build ---\n")
            f.write(build_cmd)
            f.write("echo --- Build complete ---\n")
            f.close()
        # instead, use the build_cmd_path in the command
        cmd += " -c \"" + build_cmd_path + "\""
    print("Database creation cmd " + cmd)
    ret = subprocess.call(cmd, shell=True, cwd=make_path)
    if ret != 0:
        print("***** Database creation failed *****")
        return SCAN_FAILED
    scans = args.scan_types.split(",")
    for scan_type in scans:
        if scan_type.upper() == "CERTC":
            flags |= run_certc_scan(database_path, codeQL_exe_path, scan_type)
        else:
            flags |= run_default_scan(database_path, codeQL_exe_path, scan_type)
    # get LOC scanned
    if args.loc_ql_file_loc and len(args.loc_ql_file_loc) > 0:
        if is_fw_build:           
            cmd = codeQL_exe_path + " pack download codeql/cpp-queries@latest"
            subprocess.call(cmd)
        get_LOC_Scanned(database_path, codeQL_exe_path, args.loc_ql_file_loc)
    return flags


def filter_and_upload(database_path, sarif_file, sarif_category):
    # filter the sarif_file to include the results only for the current module
    # pattern_list example  = [
    #    "+src/*.cpp",  # Include all cpp files in src   + to include
    #    "-test/path1/"  # Exclude all files under test/path1/ - to exclude
    # ]
    flags = 0
    pattern_list = get_pattern_list()
    if pattern_list:
        org_sarif_file_name = os.path.basename(sarif_file)
        filtered_sarif_file_name = org_sarif_file_name.split('.sarif')[0]
        filtered_sarif_file_name = "{}_filtered.sarif".format(filtered_sarif_file_name)
        filtered_sarif_file = os.path.join(database_path, filtered_sarif_file_name)
        filter_sarif(pattern_list, sarif_file, filtered_sarif_file)
        sarif_file = filtered_sarif_file
    print(f"[{sarif_category}] Filtered Sarif file path {sarif_file}")
    # Keep a copy reference of the pattern-filtered SARIF for upload regardless of closed filtering
    pattern_filtered_for_upload = sarif_file
    # Initialize failure detection file to original by default
    sarif_file_for_failure_detection = pattern_filtered_for_upload
    closed_count = 0
    # Further filter out results that correspond to CLOSED CodeQL alerts in the target repository
    try:
        if args.scan_repo and args.dreviewtoken:
            print(f"[{sarif_category}] Fetching closed alerts for category: {sarif_category}")
            closed_alert_keys = fetch_closed_codeql_alert_keys(args.scan_repo, args.dreviewtoken, sarif_category, branch_name=args.branch_name)
            print(f"[{sarif_category}] Found {len(closed_alert_keys)} closed alert keys for this category")
            if closed_alert_keys:
                print(f"[{sarif_category}] Fetched {len(closed_alert_keys)} closed CodeQL alert signatures; generating open-only SARIF for quality gate")
                open_only_sarif, closed_sarif, closed_count = split_closed_alerts_sarif(pattern_filtered_for_upload, closed_alert_keys)
                if closed_sarif:
                    print(f"[{sarif_category}] Closed-only results written to: {closed_sarif}")
                print(f"[{sarif_category}] Total closed CodeQL alert results filtered out: {closed_count}")
                global closed_alerts_filtered_count
                closed_alerts_filtered_count = closed_count
                # Use open-only SARIF for FAILURE detection, keep pattern file for upload
                sarif_file_for_failure_detection = open_only_sarif or pattern_filtered_for_upload
            else:
                # No closed alert keys found
                open_only_sarif = None
                closed_sarif = None
                closed_count = 0
                print(f"[{sarif_category}] No closed CodeQL alerts fetched (none found or API returned empty set)")
        else:
            print(f"[{sarif_category}] Skipping closed alert filtering: repo or token missing")
            open_only_sarif = None
            closed_sarif = None
    except Exception as e:
        # Non-fatal; continue with existing sarif
        print(f"[{sarif_category}] Warning: Failed to filter closed CodeQL alerts: {e}")
        print(f"[{sarif_category}] Using original SARIF file for failure detection due to error")
        open_only_sarif = None
        closed_sarif = None
        closed_count = 0
    # Simple analysis of result file for failures
    try:
        # First check original SARIF file before any closed filtering
        with codecs.open(pattern_filtered_for_upload, 'r', encoding="cp1252", errors="replace") as res:
            original_data = json.load(res)
            original_runs = original_data.get('runs') or []
            original_total = 0
            for r in original_runs:
                original_total += len(r.get('results') or [])
            print(f"[{sarif_category}] Original SARIF contains {original_total} total results before closed filtering")

        # Now check the file used for failure detection (after closed filtering)
        with codecs.open(sarif_file_for_failure_detection, 'r', encoding="cp1252", errors="replace") as res:
            data = json.load(res)
            runs = data.get('runs') or []
            if not runs:
                print(f"[{sarif_category}] SARIF contains no runs (treating as no findings)")
            total_results = 0
            for r in runs:
                total_results += len(r.get('results') or [])            
            print(f"[{sarif_category}] After closed filtering: {total_results} results remain")
            if total_results > 0:
                print(f"[{sarif_category}] ***** CodeQL Scan detected failures *****")
                flags |= FAILURES_DETECTED
                global total_open_codeql_issues
                total_open_codeql_issues = total_results
                print(f"[{sarif_category}] Total open CodeQL issues: {total_open_codeql_issues}")
            else:
                print(f"[{sarif_category}] No open CodeQL issues detected")
    except Exception as e:
        print(f"[{sarif_category}] Error reading SARIF file for failure detection: {e}")
        # Treat unreadable SARIF as infrastructure failure
        flags |= SCAN_FAILED
        total_results = 0

    # Record per-category details (do not rely solely on globals for aggregation)
    scan_category_details[sarif_category] = {
        'open_issues': total_results,
        'closed_filtered': closed_count
    }
    print(f"[{sarif_category}] Recorded scan details: open={total_results}, closed_filtered={closed_count}")
    # Always upload the pattern-filtered (pre-closed-filter) SARIF file
    upload_sarif_to_git(pattern_filtered_for_upload)
    return flags


def get_LOC_Scanned(database_path, codeQL_exe_path, loc_ql_file_name):
    print("***** Database Analysis for lines of code scanned*****")
    bqrs_file_name = "{}.bqrs".format(args.module_name)
    bqrs_file_path = os.path.join(database_path, bqrs_file_name)
    sys.stdout.flush()   
    # Find the location of the FLinesOfCode.ql file
    loc_ql_file_path = ""
    search_dirs = [
        os.path.expanduser(r"~/.codeql/packs"),
        os.path.expanduser(r"~/.codeql/packages"),
        os.path.expanduser(r"~/.codeql/cache"),
        os.path.join(os.environ.get("CODEQL_PACK_ROOT", "")),
        os.path.join(args.workspace, "codeql-home","codeql", "packs"),
        os.path.join(args.workspace, "codeql-home", "codeql", "qlpacks"),
    ]
    found = False
    for base_dir in search_dirs:
        if base_dir and os.path.isdir(base_dir):
            for root, dirs, files in os.walk(base_dir):
                if loc_ql_file_name in files:
                    loc_ql_file_path = os.path.join(root, loc_ql_file_name)
                    print(f"Found FLinesOfCode.ql at: {loc_ql_file_path}")
                    found = True
                    break
            if found:
                break
    cmd = codeQL_exe_path + " query run"
    cmd += " --database " + database_path
    cmd += " --output " + bqrs_file_path
    cmd += " " + loc_ql_file_path
    print("Generating LOC summary " + cmd)
    ret = subprocess.call(cmd)
    global total_loc_scanned
    if ret == 0:
        loc_out_name = "{}.json".format(args.module_name)
        loc_out_path = os.path.join(database_path, loc_out_name)
        cmd = codeQL_exe_path + " bqrs decode " + bqrs_file_path
        cmd += " --format=json --output " + loc_out_path
        print("Formatting LOC summary" + cmd)
        ret = subprocess.call(cmd)
        total_loc_scanned = filter_loc(loc_out_path)
    write_scan_details()
    if ret != 0:
        print("Database Analysis for lines of code scanned failed")


def filter_loc(file_path):
    total_loc_scanned = 0
    pattern_list = get_pattern_list()
    include_patterns_list, exclude_patterns_list = get_include_exclude_patterns(pattern_list)
    with open(file_path, 'r', encoding='utf-8') as file:
        loc_dat = json.load(file)
        total_loc_scanned = 0
        # Extract labels and numbers
        for tuple_item in loc_dat["#select"]["tuples"]:
            location = tuple_item[0]["label"]
            scanned_lines = tuple_item[1]
            rule_id = loc_dat.get('ruleId', None)
            
            # For include patterns: default to False (exclude everything not explicitly included)
            # If include_patterns_list is empty, default to True (include everything)
            include_default = len(include_patterns_list) == 0
            if not match_path_and_rule(location, rule_id, include_patterns_list, default_return=include_default):
                continue
            
            # For exclude patterns: default to True (don't exclude if no pattern matches)
            if not match_path_and_rule(location, rule_id, exclude_patterns_list, default_return=True):
                continue
            
            total_loc_scanned += scanned_lines
    return total_loc_scanned


def save_scan_data_to_mongodb():
    """Save CodeQL scan data directly to MongoDB database"""
    if not MONGODB_AVAILABLE:
        print("MongoDB functionality not available - skipping database storage")
        return
        
    try:
        # MongoDB connection - using same pattern as diagsUpdateDtnDB.py
        connection_string = "mongodb://desktop-uogm890.amd.com:27017/"
        client = MongoClient(connection_string, serverSelectionTimeoutMS=10000)
        
        # Connect to database and collection
        db = client['Jenkins']  # Note: case sensitive database name
        collection = db['CODE_QL_SCAN_DATA']
        
        # Prepare documents for each category
        current_date = datetime.now()
        documents = []
        
        # Generate the CodeQL security scanning link
        scan_link = generate_codeql_scan_link(args.scan_repo, args.branch_name, args.include_path) if args.scan_repo else ""
        print(f"CodeQL Security Scanning Link: {scan_link}")
        for category in scan_category_details.keys():
            det = scan_category_details[category]
            doc = {
                'Module_Name': args.module_name,
                'Category': category,
                'open_issues': det.get('open_issues', 0),
                'Date': current_date,  # Keep as datetime object for MongoDB
                'Scan_Link': scan_link
            }
            documents.append(doc)
        
        if documents:
            # Insert documents into MongoDB
            result = collection.insert_many(documents)
            print(f"Successfully stored {len(documents)} CodeQL scan records to MongoDB collection CODE_QL_SCAN_DATA")
            print(f"Inserted document IDs: {[str(id) for id in result.inserted_ids[:3]]}{'...' if len(result.inserted_ids) > 3 else ''}")
        else:
            print("No scan data to store in MongoDB")
            
        # Close connection
        client.close()
        
    except Exception as e:
        print(f"Failed to store CodeQL scan data to MongoDB: {e}")
        # Don't fail the entire scan if MongoDB storage fails
        pass



def write_scan_details():
    """Write (or rewrite) a comprehensive scan details summary file including per-category metrics.

    For each sarif_category we output:
      Category: <name>
        Open Issues: <count>
        Closed Filtered: <count>      

    Footer includes aggregate totals and Lines of Code Scanned (if available).
    """
    scan_details_path = os.path.join(args.workspace, f"{args.module_name}_ScanDetails.txt")
    try:
        commit_sha = get_commit_sha()
    except Exception:
        commit_sha = ""
    try:
        with open(scan_details_path, "w", encoding="utf-8") as f:
            aggregate_open = 0
            aggregate_closed = 0
            
            # Calculate aggregates first
            for category in sorted(scan_category_details.keys()):
                det = scan_category_details[category]
                aggregate_open += det.get('open_issues', 0)
                aggregate_closed += det.get('closed_filtered', 0)
            
            # Aggregates section first
            f.write("Aggregates:\n")
            f.write(f"  Aggregate Open Issues: {aggregate_open}\n")
            f.write(f"  Aggregate Closed Filtered: {aggregate_closed}\n")
            f.write("\n")
            f.write("\n")
            f.write(f"  Lines of Code Scanned: {total_loc_scanned}\n")
            f.write("\n")
            f.write("\n")
            
            # Category details (normal format with 2 lines between each)
            for category in sorted(scan_category_details.keys()):
                det = scan_category_details[category]
                open_count = det.get('open_issues', 0)
                closed_count = det.get('closed_filtered', 0)
                f.write(f"Category: {category}\n")
                f.write(f"  Open Issues: {open_count}\n")
                f.write(f"  Closed Filtered: {closed_count}\n")
                f.write("\n")
                f.write("\n")
        print(f"Wrote scan details (per-category) to {scan_details_path}")
        
    except Exception as e:
        print(f"Failed to write scan details file {scan_details_path}: {e}")


def get_pattern_list():
    pattern_list = []
    if args.exclude_path:
        exclude_path_list = args.exclude_path.split(',')
        for exclude_path in exclude_path_list:
            exclude_path = "-" + exclude_path.strip()
            pattern_list.append(exclude_path)
    if args.include_path:
        include_path_list = args.include_path.split(',')
        for include_path in include_path_list:
            include_path = "+" + include_path.strip()
            pattern_list.append(include_path)
    return pattern_list


def get_include_exclude_patterns(pattern_list, split_lines=False):
    if split_lines:
        tmp = []
        for p in pattern_list:
            tmp = tmp + re.split('\r?\n', p)
        pattern_list = tmp

    pattern_list = [parse_pattern(p) for p in pattern_list if p]
    include_patterns_list = []
    exclude_patterns_list = []
    print('Given patterns:')
    for s, fp, rp in pattern_list:
        if s:
            include_patterns_list.append((s, fp, rp))
        else:
            exclude_patterns_list.append((s, fp, rp))
    for s, fp, rp in include_patterns_list:
        print(
            'Include files: {file_pattern}    rules: {rule_pattern} ({sign})'.format(
                file_pattern=fp,
                rule_pattern=rp,
                sign='positive' if s else 'negative'
            )
        )
    for s, fp, rp in exclude_patterns_list:
        print(
            'Exclude files: {file_pattern}    rules: {rule_pattern} ({sign})'.format(
                file_pattern=fp,
                rule_pattern=rp,
                sign='positive' if s else 'negative'
            )
        )

    return include_patterns_list, exclude_patterns_list


# ---------------- Closed CodeQL Alert Filtering ----------------
def fetch_closed_codeql_alert_keys(repo_full_name, token, expected_category=None, branch_name=None):
    """Retrieve closed/dismissed CodeQL alerts from GitHub filtered by SARIF category (if provided) and
    build a set of signature keys for matching results.

    Matching logic:
      - Fetches BOTH state=closed AND state=dismissed alerts
      - If expected_category is provided, only alerts whose most_recent_instance.category matches
        (case-insensitive) are considered.
      - Each key attempts to uniquely map to a SARIF result location using:
          ruleId|path|startLine  (primary)
          ruleId|path            (fallback when line not available)
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json"
    }
    per_page = 100
    closed_keys = set()
    expected_norm = (expected_category or '').strip().lower()
    any_cat_match = False
    
    base_url = f"https://api.github.com/repos/{repo_full_name}/code-scanning/alerts"
    
    # Track unique categories seen for debugging
    categories_seen = set()
    
    # Fetch BOTH state=closed AND state=dismissed alerts
    for state in ['closed', 'dismissed']:
        page = 1
        while True:
            # Build params dict for proper URL encoding
            params = {
                'state': state,
                'tool_name': 'CodeQL',
                'per_page': per_page,
                'page': page
            }
            # Add ref parameter if branch_name is provided (server-side filtering)
            if branch_name:
                params['ref'] = branch_name
            
            resp = requests.get(base_url, headers=headers, params=params, timeout=30)
            if resp.status_code != 200:
                print(f"GitHub API error fetching {state} alerts (status {resp.status_code}): {resp.text[:300]}")
                break
            alerts = resp.json()
            if not alerts:
                break
            
            for alert in alerts:
                try:
                    rule_id = (alert.get('rule') or {}).get('id') or alert.get('rule_id') or ''
                    inst = (alert.get('most_recent_instance') or {})
                    loc = (inst.get('location') or {})
                    path = loc.get('path') or ''
                    start_line = loc.get('start_line') or inst.get('analysis_key')  # fallback
                    alert_cat = (inst.get('category') or '').strip().lower()
                    
                    # Track all categories seen
                    if alert_cat:
                        categories_seen.add(alert_cat)
                    
                    # Note: Branch filtering now done server-side via ref parameter in API request
                    
                    # Category filtering logic - made more flexible
                    category_match = False
                    if not expected_norm:
                        # If no expected category, include all alerts
                        category_match = True
                    else:
                        # Check for exact match or partial match
                        if alert_cat == expected_norm:
                            category_match = True
                        elif expected_norm in alert_cat or alert_cat in expected_norm:
                            # Allow partial matches for better coverage
                            category_match = True
                    
                    if category_match:
                        any_cat_match = True
                        
                        # Normalize path - handle multiple formats
                        path_norm = path.replace('\\', '/').lstrip('/')
                        
                        # Generate keys only if we have rule_id
                        if rule_id:
                            if path_norm:
                                # Primary key with line number if available
                                if start_line:
                                    key_with_line = f"{rule_id}|{path_norm}|{start_line}"
                                    closed_keys.add(key_with_line)
                                
                                # Fallback key without line number
                                key_without_line = f"{rule_id}|{path_norm}"
                                closed_keys.add(key_without_line)
                            else:
                                # If no path, try with rule_id only
                                closed_keys.add(rule_id)
                            
                except Exception as ie:
                    pass  # Skip alerts with parse errors
            
            page += 1
            # add safety check
            if page > 100:
                break
    
    if expected_norm and not any_cat_match:
        print(f"WARNING: No closed alerts matched category '{expected_category}'. Available categories: {sorted(categories_seen)}")
    
    return closed_keys


def result_matches_closed(result, closed_keys):
    rule_id = result.get('ruleId') or ''
    if not rule_id:
        return False
        
    # First check if rule_id alone matches (for cases with no path info)
    if rule_id in closed_keys:
        return True
        
    # Check each location in the result
    for loc in result.get('locations', []) or []:
        phys = (loc.get('physicalLocation') or {})
        art = (phys.get('artifactLocation') or {})
        uri = art.get('uri') or ''
        uri_norm = uri.replace('\\', '/').lstrip('/')
        region = phys.get('region') or {}
        start_line = region.get('startLine') or region.get('start_line')
        
        keys_to_check = []
        if uri_norm:
            # Try with line number first
            if start_line:
                keys_to_check.append(f"{rule_id}|{uri_norm}|{start_line}")
            # Always try without line number as fallback
            keys_to_check.append(f"{rule_id}|{uri_norm}")
            
        # Check all generated keys
        for k in keys_to_check:
            if k in closed_keys:
                return True
                
    return False


def split_closed_alerts_sarif(sarif_file, closed_keys):
    """Generate an open-only SARIF (closed issues removed) and a closed-only SARIF without
    altering the original sarif_file. Returns (open_only_path, closed_only_path, total_closed)."""
    try:
        with open(sarif_file, 'r', encoding='utf-8', errors='replace') as f:
            sarif_data = json.load(f)
    except Exception as e:
        print(f"Unable to read SARIF for closed alert split: {e}")
        return None, None, 0

    any_closed = False
    total_closed = 0
    closed_data = {k: v for k, v in sarif_data.items() if k != 'runs'}
    closed_data['runs'] = []

    open_data = {k: v for k, v in sarif_data.items() if k != 'runs'}
    open_data['runs'] = []

    for run in sarif_data.get('runs', []):
        orig_results = run.get('results') or []
        open_results = []
        closed_results = []
        for res in orig_results:
            if result_matches_closed(res, closed_keys):
                closed_results.append(res)
            else:
                open_results.append(res)
        if closed_results:
            any_closed = True
            closed_run = dict(run)
            closed_run['results'] = closed_results
            closed_data['runs'].append(closed_run)
            total_closed += len(closed_results)
        if open_results:
            open_run = dict(run)
            open_run['results'] = open_results
            open_data['runs'].append(open_run)

    if not any_closed:
        print("No closed results found to split")
        return None, None, 0

    base = sarif_file.rsplit('.sarif', 1)[0]
    open_path = base + '_closed_filtered.sarif'  # meaning closed issues filtered OUT
    closed_path = base + '_closed.sarif'
    try:
        with open(open_path, 'w', encoding='utf-8') as fo:
            json.dump(open_data, fo, indent=2)
        print(f"Wrote open-only (closed filtered) SARIF: {open_path}")
    except Exception as e:
        print(f"Failed to write open-only SARIF: {e}")
        open_path = None
    try:
        with open(closed_path, 'w', encoding='utf-8') as fc:
            json.dump(closed_data, fc, indent=2)
        print(f"Wrote closed-only SARIF: {closed_path}")
    except Exception as e:
        print(f"Failed to write closed-only SARIF: {e}")
        closed_path = None
    return open_path, closed_path, total_closed


if __name__ == "__main__":
    print("Python version:", sys.version)
    parser = argparse.ArgumentParser()
    parser.add_argument("-w", "--workspace", help="The location of the workspace", type=str, required=True)
    parser.add_argument("-s", "--scanfilename", help="scan file name", type=str, required=False,
                        default='windows_driver_mustfix.qls')
    parser.add_argument("-t", "--dreviewtoken", help="dreview token", type=str, required=False, default='')
    parser.add_argument("-sp", "--repo_src_path", help="src repo to be scanned for", type=str, required=False,
                        default='')
    parser.add_argument("-m", "--make_path", help="make path ", type=str, required=False, default='')
    parser.add_argument("-bn", "--branch_name", help="branch name of the repo ", type=str, required=False, default='')
    parser.add_argument("-r", "--scan_repo", help="the repo which is used foe CodeQL Scan", type=str, required=False,
                        default='')
    parser.add_argument("-sm", "--module_name", help="scan repo/module name", type=str, required=False,
                        default='')
    parser.add_argument("-expth", "--exclude_path", help="the paths to be excluded from sarif report (comma-separated)", type=str,
                        required=False, default='')
    parser.add_argument("-incpth", "--include_path", help="the paths to be included from sarif report (comma-separated)", type=str,
                        required=False, default='')
    parser.add_argument("-bldcmd", "--build_cmd", help="the build command with comma separated for line breaks",
                        type=str, required=False, default='')
    parser.add_argument("-scans", "--scan_types", help="the scan types needed", type=str, required=True, default='')
    parser.add_argument("-cmp", "--complier_type", help="the compiler type to be used for make",
                        type=str, required=False, default='REGULAR')
    parser.add_argument("-locf", "--loc_ql_file_loc", help="The location of the lines of code ql file",
                        type=str, required=False, default="")
    parser.add_argument("-cmkf", "--cmake_folder_name", help="CMake folder name under DK_ROOT/cmake",
                        type=str, required=False, default="cmake-3.28.3-windows-x86_64")
    args = parser.parse_args()
    all_repo_return_code = 0  # reserved if future multi-repo aggregation needed
    return_code = 0
    print("************************** SCANNING REPO : " + args.module_name + " **************************")
    sys.stdout.flush()
    return_code = codeQL_Scan()
    if return_code & SCAN_FAILED:
        print("ERROR: One or more scan infrastructure steps failed for %s" % args.module_name)
    if return_code & FAILURES_DETECTED:
        print("NOTICE: CodeQL Scan detected errors/warnings present for %s" % args.module_name)
    
    # Save scan data to MongoDB before exit
    print("***** Saving CodeQL scan data to MongoDB *****")
    save_scan_data_to_mongodb()
    
    # Exit with combined bitmask; callers can decode bits
    sys.exit(return_code)
