# CodeQL Scan Pipeline

A comprehensive CodeQL scanning infrastructure for automated static analysis, SARIF result processing, and metrics tracking.

## Overview

This scanning system consists of three main Python scripts that work together to:
1. Run CodeQL static analysis scans on C/C++ codebases
2. Filter and upload SARIF results to GitHub Code Scanning
3. Store scan metrics in MongoDB for tracking and reporting

---

## Features

- **Automated CodeQL database creation** from source code
- **Multiple scan types** support (default queries, CERT-C standards)
- **Flexible path filtering** with glob patterns for include/exclude
- **Closed alert filtering** - automatically excludes previously dismissed issues
- **SARIF upload** to GitHub Code Scanning API
- **MongoDB integration** for metrics persistence and trending
- **Lines of Code tracking** for scan coverage metrics
- **Jenkins CI/CD integration** ready

---

## Scripts

### 1. `globber.py` - Pattern Matching Library

A utility library for glob-style pattern matching used by the scan scripts.

**Features:**
- Supports `**` for recursive directory matching
- Supports `*` for single-level wildcards
- Used for include/exclude path filtering in SARIF results

---

### 2. `run_codeql_scan.py` - Main Scan Script

The primary script that orchestrates CodeQL database creation, analysis, and result processing.

#### Usage

```bash
python run_codeql_scan.py \
    -w <workspace> \
    -s <scan_file> \
    -t <github_token> \
    -sp <source_path> \
    -m <make_path> \
    -bn <branch_name> \
    -r <repo> \
    -sm <module_name> \
    -scans <scan_types> \
    [-expth <exclude_paths>] \
    [-incpth <include_paths>] \
    [-bldcmd <build_command>] \
    [-cmp <compiler_type>] \
    [-locf <loc_ql_file>] \
    [-cmkf <cmake_folder>]
```

#### Arguments

| Argument | Short | Required | Default | Description |
|----------|-------|----------|---------|-------------|
| `--workspace` | `-w` | Yes | - | Workspace directory path |
| `--scanfilename` | `-s` | No | `windows_driver_mustfix.qls` | CodeQL query suite file |
| `--dreviewtoken` | `-t` | No | `''` | GitHub API token for authentication |
| `--repo_src_path` | `-sp` | No | `''` | Source repository path relative to workspace |
| `--make_path` | `-m` | No | `''` | Build directory path |
| `--branch_name` | `-bn` | No | `''` | Git branch name for scanning |
| `--scan_repo` | `-r` | No | `''` | GitHub repository (owner/repo format) |
| `--module_name` | `-sm` | No | `''` | Module/scan identifier name |
| `--exclude_path` | `-expth` | No | `''` | Comma-separated paths to exclude |
| `--include_path` | `-incpth` | No | `''` | Comma-separated paths to include |
| `--build_cmd` | `-bldcmd` | No | `''` | Build command (comma-separated for line breaks) |
| `--scan_types` | `-scans` | Yes | - | Scan types: `default`, `certc`, or comma-separated |
| `--complier_type` | `-cmp` | No | `REGULAR` | Compiler type (`REGULAR` or `XTENSA`) |
| `--loc_ql_file_loc` | `-locf` | No | `''` | Lines of Code query file name |
| `--cmake_folder_name` | `-cmkf` | No | `cmake-3.28.3-windows-x86_64` | CMake folder name |

#### Return Codes (Bitmask)

| Code | Name | Description |
|------|------|-------------|
| `0x00` | Success | Scan completed with no issues |
| `0x01` | `SCAN_FAILED` | Infrastructure/execution failure |
| `0x02` | `FAILURES_DETECTED` | CodeQL found open issues (quality gate failure) |
| `0x03` | Both | Infrastructure failure AND findings detected |

#### Workflow

1. **Database Creation**
   - Cleans existing CodeQL database
   - Creates new database from source code
   - Supports custom build commands

2. **Analysis**
   - Runs specified query suites (default, CERT-C, etc.)
   - Generates SARIF output files

3. **Filtering**
   - Applies include/exclude path patterns
   - Filters out closed GitHub alerts (prevents duplicate reporting)
   - Generates filtered SARIF files

4. **Upload**
   - Compresses SARIF to gzip
   - Encodes to base64
   - Uploads to GitHub Code Scanning API

5. **Metrics Storage**
   - Saves scan results to MongoDB
   - Records open issues, closed filtered count, LOC scanned

#### Example

```bash
python run_codeql_scan.py \
    -w "/home/jenkins/workspace/CodeQL" \
    -s "cpp-security-and-quality.qls" \
    -t "$GITHUB_TOKEN" \
    -sp "src" \
    -m "src/build" \
    -bn "main" \
    -r "myorg/myrepo" \
    -sm "MyProject" \
    -scans "default,certc" \
    -incpth "src/**,lib/**" \
    -expth "test/**,vendor/**" \
    -bldcmd "cmake -B build,make -j8"
```

---

### 3. `update_codeQL_scan_DB.py` - Database Update Script

Standalone script to fetch open CodeQL alerts from GitHub and update MongoDB without running a full scan.

#### Usage

```bash
python update_codeQL_scan_DB.py \
    -w <workspace> \
    -t <github_token> \
    -bn <branch_name> \
    -r <repo> \
    -sm <module_name> \
    -sc <category> \
    -incpth <include_paths> \
    -db <db_host> \
    -m <mongodb_name>
```

#### Arguments

| Argument | Short | Required | Description |
|----------|-------|----------|-------------|
| `--workspace` | `-w` | Yes | Workspace directory path |
| `--token` | `-t` | Yes | GitHub API token |
| `--branch_name` | `-bn` | Yes | Branch name to query |
| `--repo` | `-r` | Yes | Repository (owner/repo format) |
| `--module_name` | `-sm` | Yes | Module name identifier |
| `--category` | `-sc` | Yes | Scan category identifier |
| `--include_path` | `-incpth` | Yes | Include paths (comma-separated) |
| `--db_host` | `-db` | Yes | MongoDB host name |
| `--mongodb` | `-m` | Yes | MongoDB database name |

#### Example

```bash
python update_codeQL_scan_DB.py \
    -w "/home/jenkins/workspace" \
    -t "$GITHUB_TOKEN" \
    -bn "main" \
    -r "myorg/myrepo" \
    -sm "MyProject" \
    -sc "default" \
    -incpth "src/**" \
    -db "mongodb.example.com" \
    -m "codeql_metrics"
```

---

## Pattern Syntax

### Include/Exclude Patterns

Patterns use glob-style matching with special prefixes:

| Prefix | Meaning | Example |
|--------|---------|---------|
| `+` | Include path | `+src/**/*.cpp` |
| `-` | Exclude path | `-test/**` |
| `:` | Rule separator | `src/**:cpp/security/*` |

### Pattern Examples

```
# Include all C++ files in src directory
+src/**/*.cpp

# Exclude all test directories
-**/test/**

# Include specific path with rule filter
+core/**:cpp/dangerous-function-use

# Escape special characters
+path\+with\+plus/**
```

---

## MongoDB Schema

### Collection: `CODE_QL_SCAN_DATA`

| Field | Type | Description |
|-------|------|-------------|
| `Module_Name` | String | Module/scan identifier |
| `Category` | String | Format: `{module}_{scan_type}` |
| `open_issues` | Integer | Count of open CodeQL findings |
| `Date` | DateTime | Scan timestamp |
| `Scan_Link` | String | GitHub security scanning URL |

---

## Output Files

### Generated During Scan

| File | Description |
|------|-------------|
| `{category}.sarif` | Raw scan results |
| `{category}_filtered.sarif` | After include/exclude filtering |
| `{category}_closed_filtered.sarif` | Open issues only (closed removed) |
| `{category}_closed.sarif` | Closed issues only (for debugging) |
| `{module}_ScanDetails.txt` | Summary report |
| `{module}.bqrs` | Lines of code query results |
| `{module}.json` | LOC summary in JSON |

### Scan Details Format

```
Aggregates:
  Aggregate Open Issues: 15
  Aggregate Closed Filtered: 5

  Lines of Code Scanned: 125000


Category: MyProject_default
  Open Issues: 10
  Closed Filtered: 3


Category: MyProject_certc
  Open Issues: 5
  Closed Filtered: 2
```

---

## Closed Alert Filtering

The system automatically filters out previously closed/dismissed alerts to prevent re-reporting:

1. **Fetches closed alerts** from GitHub Code Scanning API
2. **Builds signature keys** using: `{ruleId}|{path}|{startLine}`
3. **Matches against SARIF results** and removes duplicates
4. **Reports only new/open issues** in failure detection

This prevents the quality gate from failing on issues that have already been reviewed and closed.

---

## CI/CD Integration

### Jenkins Pipeline Example

```groovy
pipeline {
    agent any
    
    environment {
        GITHUB_TOKEN = credentials('github-codeql-token')
    }
    
    stages {
        stage('CodeQL Scan') {
            steps {
                script {
                    def exitCode = sh(
                        script: """
                            python run_codeql_scan.py \
                                -w "${WORKSPACE}" \
                                -t "${GITHUB_TOKEN}" \
                                -bn "${BRANCH_NAME}" \
                                -r "myorg/myrepo" \
                                -sm "MyProject" \
                                -scans "default" \
                                -sp "src" \
                                -m "src/build" \
                                -incpth "src/**"
                        """,
                        returnStatus: true
                    )
                    
                    if (exitCode & 0x01) {
                        error("CodeQL scan infrastructure failed")
                    }
                    if (exitCode & 0x02) {
                        unstable("CodeQL found open issues")
                    }
                }
            }
        }
    }
}
```

### GitHub Actions Example

```yaml
name: CodeQL Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  codeql-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Setup Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.9'
          
      - name: Install CodeQL
        run: |
          wget https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz
          tar -xzf codeql-bundle-linux64.tar.gz
          
      - name: Run CodeQL Scan
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python run_codeql_scan.py \
            -w "${{ github.workspace }}" \
            -t "$GITHUB_TOKEN" \
            -bn "${{ github.ref_name }}" \
            -r "${{ github.repository }}" \
            -sm "MyProject" \
            -scans "default"
```

---

## Configuration

### Environment Variables

| Variable | Description |
|----------|-------------|
| `DK_ROOT` | Development kit root path (for cmake/make paths) |
| `CODEQL_PACK_ROOT` | CodeQL pack installation directory |

### MongoDB Configuration

Update the connection string in the scripts to match your MongoDB setup:

```python
connection_string = "mongodb://your-mongodb-host:27017/"
```

---

## Troubleshooting

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| `pymongo not found` | MongoDB driver missing | Script auto-installs; verify pip access |
| `Database creation failed` | Build command error | Check `-bldcmd` syntax and paths |
| `GitHub API error 403` | Token permission issue | Ensure token has `security_events` scope |
| `No closed alerts matched category` | Category mismatch | Verify SARIF category matches GitHub |

### Debug Logging

Enable additional output by checking generated files:
- SARIF files for raw/filtered results
- `*_ScanDetails.txt` for summary metrics
- Console output for API responses

---

## Dependencies

- **Python 3.7+**
- **CodeQL CLI** (downloadable from GitHub)
- **pymongo** (auto-installed if missing)
- **requests** (for GitHub API)
- **globber** (included pattern matching library)

### Install Dependencies

```bash
pip install pymongo requests
```

---

## License

MIT License - See LICENSE file for details.

---

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## Security

- Store GitHub tokens securely (environment variables or secrets management)
- SARIF files may contain source code snippets - handle appropriately
- Use internal network for MongoDB connections in production
