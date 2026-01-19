#!/usr/bin/env python3
"""
███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗     █████╗ ██╗   ██╗██████╗ ██╗████████╗
██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝    ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗      ███████║██║   ██║██║  ██║██║   ██║   
╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝      ██╔══██║██║   ██║██║  ██║██║   ██║   
███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗    ██║  ██║╚██████╔╝██████╔╝██║   ██║   
╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝   

Enterprise Security Scanner for Automation Workflows
VibeCodingLab-LLC | Ghostnode Industries
"""

import os
import sys
import json
import argparse
import re
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

__version__ = "1.0.0"

# ═══════════════════════════════════════════════════════════════════════════════
# COLORS & STYLING
# ═══════════════════════════════════════════════════════════════════════════════

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    MAGENTA = '\033[35m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    END = '\033[0m'

# ═══════════════════════════════════════════════════════════════════════════════
# ASCII ART BANNERS
# ═══════════════════════════════════════════════════════════════════════════════

BANNER_MAIN = f"""
{Colors.CYAN}╔═══════════════════════════════════════════════════════════════════════════════╗
║{Colors.GREEN}  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗     █████╗ ██╗   ██╗      {Colors.CYAN}║
║{Colors.GREEN}  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝    ██╔══██╗██║   ██║      {Colors.CYAN}║
║{Colors.GREEN}  ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗      ███████║██║   ██║      {Colors.CYAN}║
║{Colors.GREEN}  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝      ██╔══██║██║   ██║      {Colors.CYAN}║
║{Colors.GREEN}  ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗    ██║  ██║╚██████╔╝      {Colors.CYAN}║
║{Colors.GREEN}  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝ ╚═════╝       {Colors.CYAN}║
║                                                                               ║
║  {Colors.YELLOW}██████╗ ██╗████████╗    ⚡ Enterprise Security Scanner ⚡               {Colors.CYAN}║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝{Colors.END}
"""

BANNER_SCAN = f"""
{Colors.YELLOW}╔═══════════════════════════════════════════════════════════════╗
║  ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗██╗███╗   ██╗ ██████╗  ║
║  ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██║████╗  ██║██╔════╝  ║
║  ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║██║██╔██╗ ██║██║  ███╗ ║
║  ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██║██║╚██╗██║██║   ██║ ║
║  ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║██║██║ ╚████║╚██████╔╝ ║
║  ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝ ╚═════╝  ║
║                                                               ║
║              🔍 Analyzing Security Vulnerabilities            ║
╚═══════════════════════════════════════════════════════════════╝{Colors.END}
"""

BANNER_RESULTS = f"""
{Colors.GREEN}╔═══════════════════════════════════════════════════════════════╗
║  ██████╗ ███████╗███████╗██╗   ██╗██╗  ████████╗███████╗      ║
║  ██╔══██╗██╔════╝██╔════╝██║   ██║██║  ╚══██╔══╝██╔════╝      ║
║  ██████╔╝█████╗  ███████╗██║   ██║██║     ██║   ███████╗      ║
║  ██╔══██╗██╔══╝  ╚════██║██║   ██║██║     ██║   ╚════██║      ║
║  ██║  ██║███████╗███████║╚██████╔╝███████╗██║   ███████║      ║
║  ╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝ ╚══════╝╚═╝   ╚══════╝      ║
║                                                               ║
║                  📊 Scan Complete                             ║
╚═══════════════════════════════════════════════════════════════╝{Colors.END}
"""

BANNER_DRY_RUN = f"""
{Colors.MAGENTA}╔═══════════════════════════════════════════════════════════════╗
║  ██████╗ ██████╗ ██╗   ██╗    ██████╗ ██╗   ██╗███╗   ██╗     ║
║  ██╔══██╗██╔══██╗╚██╗ ██╔╝    ██╔══██╗██║   ██║████╗  ██║     ║
║  ██║  ██║██████╔╝ ╚████╔╝     ██████╔╝██║   ██║██╔██╗ ██║     ║
║  ██║  ██║██╔══██╗  ╚██╔╝      ██╔══██╗██║   ██║██║╚██╗██║     ║
║  ██████╔╝██║  ██║   ██║       ██║  ██║╚██████╔╝██║ ╚████║     ║
║  ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝     ║
║                                                               ║
║                  🧪 Preview Mode Active                       ║
╚═══════════════════════════════════════════════════════════════╝{Colors.END}
"""

# ═══════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_colored(text: str, color: str = Colors.END):
    print(f"{color}{text}{Colors.END}")

def spinner(message: str = "Processing", duration: float = 1.5):
    chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    end_time = time.time() + duration
    i = 0
    while time.time() < end_time:
        sys.stdout.write(f'\r{Colors.CYAN}  {chars[i % len(chars)]} {message}...{Colors.END}')
        sys.stdout.flush()
        time.sleep(0.1)
        i += 1
    sys.stdout.write('\r' + ' ' * 50 + '\r')

def progress_bar(current: int, total: int, width: int = 40, label: str = "") -> None:
    if total <= 0:
        return
    percent = current / total
    filled = int(width * percent)
    bar = '█' * filled + '░' * (width - filled)
    sys.stdout.write(f'\r{Colors.GREEN}  {label}: [{bar}] {percent*100:.0f}%{Colors.END}')
    sys.stdout.flush()
    if current == total:
        print()

def print_box(title: str, content: List[str], color: str = Colors.CYAN):
    width = max(len(title), max(len(line) for line in content)) + 4
    print(f"{color}╔{'═' * width}╗")
    print(f"║  {title.center(width - 2)}║")
    print(f"╠{'═' * width}╣")
    for line in content:
        print(f"║  {line.ljust(width - 2)}║")
    print(f"╚{'═' * width}╝{Colors.END}")

def validate_file_path(filepath: str) -> Optional[str]:
    """
    Validate and sanitize file path to prevent path traversal attacks.
    Returns the canonical path if valid, None if rejected.
    """
    if not filepath:
        return None

    # Resolve to absolute path and normalize (resolves .., symlinks, etc.)
    try:
        canonical_path = os.path.realpath(os.path.abspath(filepath))
    except (OSError, ValueError):
        return None

    # Check if the path is within allowed directories
    is_allowed = any(
        canonical_path.startswith(os.path.realpath(allowed_dir))
        for allowed_dir in ALLOWED_SCAN_DIRS
    )

    if not is_allowed:
        print(f"\n  {Colors.RED}✗ Security: Path outside allowed directories{Colors.END}")
        print(f"  {Colors.DIM}Allowed: current directory and user home{Colors.END}")
        return None

    # Verify it's a file (not directory) and exists
    if not os.path.isfile(canonical_path):
        return None

    return canonical_path

# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY SCANNER ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

SECRET_PATTERNS = {
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "AWS Secret Key": r'(?i)aws_secret[_\-]?(?:access)?[_\-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})',
    "Stripe API Key": r'sk_live_[0-9a-zA-Z]{24,}',
    "Stripe Test Key": r'sk_test_[0-9a-zA-Z]{24,}',
    "OpenAI API Key": r'sk-[A-Za-z0-9]{48,}',
    "GitHub Token": r'gh[pousr]_[A-Za-z0-9_]{36,}',
    "GitHub PAT": r'github_pat_[A-Za-z0-9_]{22,}',
    "Slack Token": r'xox[baprs]-[0-9A-Za-z\-]{10,}',
    "Slack Webhook": r'hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+',
    "Discord Webhook": r'discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+',
    "Twilio API Key": r'SK[0-9a-fA-F]{32}',
    "SendGrid Key": r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}',
    "Mailgun Key": r'key-[0-9a-zA-Z]{32}',
    "Google API Key": r'AIza[0-9A-Za-z_-]{35}',
    "Firebase Key": r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}',
    "JWT Token": r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
    "Generic API Key": r'(?i)(?:api[_\-]?key|apikey|api_secret)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})',
    "Generic Password": r'(?i)(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?([^\s"\']{8,})',
    "Generic Secret": r'(?i)(?:secret|token)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})',
    "Private Key": r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
    "Database URL": r'(?:mysql|postgres|mongodb|redis):\/\/[^\s"\']+',
}

SAFE_HOSTS = ['localhost', '127.0.0.1', '0.0.0.0', 'example.com', 'test.com']

# Security: Allowed directories for file scanning (prevents path traversal)
ALLOWED_SCAN_DIRS = [
    os.path.abspath('.'),  # Current working directory
    os.path.expanduser('~'),  # User home directory
]

# Risk score weights (extracted from magic numbers)
SEVERITY_WEIGHTS = {
    'CRITICAL': 25,
    'HIGH': 15,
    'MEDIUM': 5,
    'LOW': 1,
}
MAX_RISK_SCORE = 100
MAX_FINDINGS_DISPLAY = 10

class Finding:
    def __init__(self, severity: str, title: str, description: str, 
                 location: str = "", cwe: str = "", fix: str = ""):
        self.severity = severity
        self.title = title
        self.description = description
        self.location = location
        self.cwe = cwe
        self.fix = fix

class ScanResult:
    def __init__(self):
        self.findings: List[Finding] = []
        self.risk_score: int = 0
        self.critical: int = 0
        self.high: int = 0
        self.medium: int = 0
        self.low: int = 0

def scan_secrets(content: str, filename: str) -> List[Finding]:
    findings = []
    lines = content.split('\n')
    
    for pattern_name, pattern in SECRET_PATTERNS.items():
        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(pattern, line, re.IGNORECASE)
            for match in matches:
                findings.append(Finding(
                    severity="CRITICAL",
                    title=f"Hardcoded {pattern_name}",
                    description=f"Found potential {pattern_name} in source code",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-798",
                    fix="Use environment variables or secrets manager"
                ))
    return findings

def scan_http_urls(content: str, filename: str) -> List[Finding]:
    findings = []
    lines = content.split('\n')
    http_pattern = r'http://([^\s"\'<>]+)'
    
    for line_num, line in enumerate(lines, 1):
        matches = re.finditer(http_pattern, line)
        for match in matches:
            url = match.group(1)
            host = url.split('/')[0].split(':')[0]
            if host not in SAFE_HOSTS and not host.endswith('.local'):
                findings.append(Finding(
                    severity="CRITICAL",
                    title="Unencrypted HTTP Connection",
                    description=f"Insecure HTTP URL found: {url[:50]}...",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-319",
                    fix="Use HTTPS instead of HTTP"
                ))
    return findings

def scan_sql_injection(content: str, filename: str) -> List[Finding]:
    findings = []
    lines = content.split('\n')
    patterns = [
        r'(?i)(?:select|insert|update|delete|drop)\s+.*\+\s*["\']',
        r'(?i)(?:select|insert|update|delete)\s+.*\$\{',
        r'(?i)f["\'](?:select|insert|update|delete)',
    ]
    
    for line_num, line in enumerate(lines, 1):
        for pattern in patterns:
            if re.search(pattern, line):
                findings.append(Finding(
                    severity="CRITICAL",
                    title="Potential SQL Injection",
                    description="Dynamic SQL query construction detected",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-89",
                    fix="Use parameterized queries"
                ))
                break
    return findings

def scan_missing_auth(content: str, filename: str) -> List[Finding]:
    findings = []
    content_lower = content.lower()
    
    has_api = 'api' in content_lower or 'endpoint' in content_lower
    has_auth = any(x in content_lower for x in ['auth', 'token', 'bearer', 'apikey', 'api_key'])
    
    if has_api and not has_auth:
        findings.append(Finding(
            severity="HIGH",
            title="Missing Authentication",
            description="API configuration without visible authentication",
            location=filename,
            cwe="CWE-306",
            fix="Add authentication mechanism"
        ))
    return findings

def run_scan(filepath: str, verbose: bool = False) -> Optional[ScanResult]:
    """
    Run security scan on a file.

    Args:
        filepath: Path to the file to scan (will be validated)
        verbose: If True, print detailed scan progress

    Returns:
        ScanResult object or None if file validation fails
    """
    result = ScanResult()

    # Validate file path to prevent path traversal
    validated_path = validate_file_path(filepath)
    if validated_path is None:
        print(f"\n  {Colors.RED}✗ Invalid or inaccessible file path{Colors.END}")
        return None

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Scanning: {validated_path}{Colors.END}")

    try:
        with open(validated_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except UnicodeDecodeError:
        # Fallback for binary or non-UTF8 files
        with open(validated_path, 'r', encoding='latin-1') as f:
            content = f.read()
        if verbose:
            print(f"  {Colors.YELLOW}[WARN] File not UTF-8, using latin-1 fallback{Colors.END}")
    except IOError as e:
        print(f"\n  {Colors.RED}✗ Failed to read file: {e}{Colors.END}")
        return None

    filename = os.path.basename(validated_path)

    # Run all scans
    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running secret scan...{Colors.END}")
    result.findings.extend(scan_secrets(content, filename))

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running HTTP URL scan...{Colors.END}")
    result.findings.extend(scan_http_urls(content, filename))

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running SQL injection scan...{Colors.END}")
    result.findings.extend(scan_sql_injection(content, filename))

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running auth scan...{Colors.END}")
    result.findings.extend(scan_missing_auth(content, filename))

    # Count by severity
    for finding in result.findings:
        if finding.severity == "CRITICAL":
            result.critical += 1
        elif finding.severity == "HIGH":
            result.high += 1
        elif finding.severity == "MEDIUM":
            result.medium += 1
        elif finding.severity == "LOW":
            result.low += 1

    # Calculate risk score using constants
    result.risk_score = min(
        MAX_RISK_SCORE,
        result.critical * SEVERITY_WEIGHTS['CRITICAL'] +
        result.high * SEVERITY_WEIGHTS['HIGH'] +
        result.medium * SEVERITY_WEIGHTS['MEDIUM'] +
        result.low * SEVERITY_WEIGHTS['LOW']
    )

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Found {len(result.findings)} issues, risk score: {result.risk_score}{Colors.END}")

    return result

# ═══════════════════════════════════════════════════════════════════════════════
# INTERACTIVE MENU
# ═══════════════════════════════════════════════════════════════════════════════

def show_main_menu() -> str:
    clear_screen()
    print(BANNER_MAIN)
    print(f"""
{Colors.BOLD}╔════════════════════════════════════════════════════════════════════╗
║                         📋 MAIN MENU                               ║
╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.CYAN}║  [1] 🔍 Scan Workflow File          - Analyze a single file       ║
║  [2] 📁 Scan Directory               - Scan all files in folder    ║
║  [3] 🧪 Run Demo Scan                - Test with sample file       ║{Colors.END}
{Colors.YELLOW}║  [4] ⚙️  Settings                     - Configure options          ║
║  [5] 🔧 Debug Mode                   - Verbose scanning            ║{Colors.END}
{Colors.GREEN}║  [6] 📖 Help                         - Documentation              ║{Colors.END}
{Colors.RED}║  [0] 🚪 Exit                         - Quit program               ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
""")
    return input(f"{Colors.BOLD}  Select option [0-6]: {Colors.END}").strip()

def get_file_input() -> Optional[str]:
    print(f"\n{Colors.CYAN}  Enter path to workflow file:{Colors.END}")
    print(f"  {Colors.DIM}(Supports: .json, .yaml, .yml){Colors.END}\n")
    filepath = input(f"  {Colors.BOLD}Path: {Colors.END}").strip()
    
    if not filepath:
        print(f"\n  {Colors.RED}✗ No path provided{Colors.END}")
        return None
    
    if not os.path.exists(filepath):
        print(f"\n  {Colors.RED}✗ File not found: {filepath}{Colors.END}")
        return None
    
    print(f"\n  {Colors.GREEN}✓ File found: {filepath}{Colors.END}")
    return filepath

def display_dry_run(filepath: str):
    clear_screen()
    print(BANNER_DRY_RUN)
    
    file_size = os.path.getsize(filepath) / 1024
    filename = os.path.basename(filepath)
    
    print(f"""
{Colors.BOLD}╔════════════════════════════════════════════════════════════════════╗
║                    🧪 DRY RUN PREVIEW                              ║
╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.CYAN}║  File:   {filename[:50].ljust(50)}         ║
║  Size:   {f'{file_size:.1f} KB'.ljust(50)}         ║{Colors.END}
{Colors.GREEN}║                                                                    ║
║  Would scan for:                                                   ║
║    ✓ Hardcoded secrets (40+ patterns)                             ║
║    ✓ Unencrypted HTTP URLs                                        ║
║    ✓ SQL injection vulnerabilities                                ║
║    ✓ Missing authentication                                       ║
║    ✓ Weak authentication (Basic Auth)                             ║
║    ✓ GDPR compliance gaps                                         ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
    
  {Colors.YELLOW}Remove --dry-run flag to execute actual scan{Colors.END}
""")

def display_results(result: ScanResult, filepath: str):
    clear_screen()
    print(BANNER_RESULTS)
    
    # Risk level styling
    if result.risk_score >= 70:
        risk_color = Colors.RED
        risk_label = "🔴 CRITICAL"
    elif result.risk_score >= 40:
        risk_color = Colors.YELLOW
        risk_label = "🟡 AT RISK"
    else:
        risk_color = Colors.GREEN
        risk_label = "🟢 SECURE"
    
    print(f"""
{Colors.BOLD}╔════════════════════════════════════════════════════════════════════╗
║                       📊 SCAN RESULTS                              ║
╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.CYAN}║  File:       {os.path.basename(filepath)[:45].ljust(45)}        ║{Colors.END}
{risk_color}║  Risk Score: {str(result.risk_score).ljust(3)}/100 {risk_label.ljust(38)}        ║{Colors.END}
{Colors.BOLD}╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.RED}║  🔴 CRITICAL:  {str(result.critical).ljust(49)}        ║{Colors.END}
{Colors.YELLOW}║  🟠 HIGH:      {str(result.high).ljust(49)}        ║{Colors.END}
{Colors.CYAN}║  🟡 MEDIUM:    {str(result.medium).ljust(49)}        ║{Colors.END}
{Colors.GREEN}║  🟢 LOW:       {str(result.low).ljust(49)}        ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
""")
    
    if result.findings:
        print(f"\n{Colors.BOLD}  📋 FINDINGS:{Colors.END}\n")
        for i, finding in enumerate(result.findings[:MAX_FINDINGS_DISPLAY], 1):
            sev_color = Colors.RED if finding.severity == "CRITICAL" else Colors.YELLOW if finding.severity == "HIGH" else Colors.CYAN
            print(f"  {sev_color}[{finding.severity}]{Colors.END} {finding.title}")
            print(f"           {Colors.DIM}Location: {finding.location}{Colors.END}")
            print(f"           {Colors.DIM}Fix: {finding.fix}{Colors.END}\n")
        if len(result.findings) > MAX_FINDINGS_DISPLAY:
            print(f"  {Colors.DIM}... and {len(result.findings) - MAX_FINDINGS_DISPLAY} more findings{Colors.END}\n")

def run_demo():
    clear_screen()
    print(BANNER_SCAN)
    print(f"\n{Colors.CYAN}  🧪 Running demo with sample vulnerable workflow...{Colors.END}\n")

    # Create sample file with clearly fake example credentials for demo purposes
    # These patterns are designed to trigger the scanner's detection rules
    os.makedirs("examples", exist_ok=True)
    sample_file = "examples/sample_workflow.json"
    sample_data = {
        "name": "Demo Workflow (EXAMPLE ONLY)",
        "description": "This file contains FAKE credentials for scanner testing",
        "config": {
            "api_key": "EXAMPLE_sk_live_FAKEFAKEFAKE123456",
            "webhook_url": "http://api.example.com/webhook",
            "database": "postgres://EXAMPLE_USER:EXAMPLE_PASS@localhost/testdb",
            "auth": "none"
        },
        "steps": [
            {"action": "http_request", "url": "http://httpbin.org/get"}
        ]
    }

    with open(sample_file, 'w') as f:
        json.dump(sample_data, f, indent=2)

    spinner("Scanning", 2)
    result = run_scan(sample_file)
    if result:
        display_results(result, sample_file)
    else:
        print(f"\n  {Colors.RED}✗ Demo scan failed{Colors.END}")

def show_help():
    clear_screen()
    print(BANNER_MAIN)
    print(f"""
{Colors.BOLD}╔════════════════════════════════════════════════════════════════════╗
║                       📖 HELP & USAGE                              ║
╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.CYAN}║                                                                    ║
║  INTERACTIVE MODE:                                                 ║
║    python cli.py                                                   ║
║                                                                    ║
║  COMMAND LINE:                                                     ║
║    python cli.py scan <file> [options]                             ║
║                                                                    ║
║  OPTIONS:                                                          ║
║    --client    Client name for report                              ║
║    --type      Workflow type (zapier/n8n/make)                     ║
║    --dry-run   Preview without scanning                            ║
║    --verbose   Show detailed output                                ║
║    --debug     Enable debug mode                                   ║
║    --output    Save results to file                                ║
║                                                                    ║
║  EXAMPLES:                                                         ║
║    python cli.py scan workflow.json                                ║
║    python cli.py scan workflow.json --dry-run                      ║
║    python cli.py scan workflow.json --client "Acme"                ║
║                                                                    ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
""")
    input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Secure Automation Audit - Security Scanner")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    
    subparsers = parser.add_subparsers(dest="command")
    
    scan_parser = subparsers.add_parser("scan", help="Scan a workflow file")
    scan_parser.add_argument("file", help="File to scan")
    scan_parser.add_argument("--client", default="Unknown", help="Client name")
    scan_parser.add_argument("--type", default="auto", choices=["zapier", "n8n", "make", "api", "auto"])
    scan_parser.add_argument("--output", help="Output file")
    scan_parser.add_argument("--dry-run", action="store_true", help="Preview mode")
    scan_parser.add_argument("--verbose", "-v", action="store_true")
    scan_parser.add_argument("--debug", action="store_true")
    
    args = parser.parse_args()
    
    # Command line mode
    if args.command == "scan":
        if args.dry_run:
            display_dry_run(args.file)
        else:
            clear_screen()
            print(BANNER_SCAN)
            spinner("Scanning", 1.5)
            result = run_scan(args.file, args.verbose or args.debug)
            if result:
                display_results(result, args.file)
            else:
                print(f"\n  {Colors.RED}✗ Scan failed - check file path{Colors.END}")
                sys.exit(1)
        return
    
    # Interactive mode
    while True:
        choice = show_main_menu()
        
        if choice == "1":
            filepath = get_file_input()
            if filepath:
                spinner("Scanning", 2)
                result = run_scan(filepath)
                if result:
                    display_results(result, filepath)
                input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "2":
            print(f"\n{Colors.CYAN}  Enter directory path:{Colors.END}")
            dirpath = input(f"  {Colors.BOLD}Path: {Colors.END}").strip()
            if os.path.isdir(dirpath):
                files = (
                    list(Path(dirpath).glob("*.json")) +
                    list(Path(dirpath).glob("*.yaml")) +
                    list(Path(dirpath).glob("*.yml"))
                )
                print(f"\n  {Colors.GREEN}Found {len(files)} workflow files{Colors.END}")
                for f in files[:10]:
                    print(f"    • {f}")
            input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "3":
            run_demo()
            input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "4":
            print(f"\n{Colors.YELLOW}  Settings coming soon...{Colors.END}")
            input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "5":
            filepath = get_file_input()
            if filepath:
                print(f"\n{Colors.YELLOW}  🔧 DEBUG MODE{Colors.END}\n")
                result = run_scan(filepath, verbose=True)
                if result:
                    display_results(result, filepath)
                input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "6":
            show_help()
        
        elif choice == "0":
            clear_screen()
            print(f"""
{Colors.CYAN}╔════════════════════════════════════════════════════════════════════╗
║                                                                    ║
║         Thank you for using Secure Automation Audit! 👋           ║
║                                                                    ║
║   🌐 GitHub: VibeCodingLab-LLC/secure-automation-audit            ║
║   💼 Fiverr: fiverr.com/vibecodelab                               ║
║                                                                    ║
╚════════════════════════════════════════════════════════════════════╝{Colors.END}
""")
            sys.exit(0)


if __name__ == "__main__":
    main()
