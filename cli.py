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
import unicodedata
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlparse
from enum import Enum

__version__ = "1.1.0"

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
# CONFIGURATION CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════

# Maximum file size to scan (50 MB)
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024

# Maximum line length to process (prevents ReDoS on very long lines)
MAX_LINE_LENGTH = 10000

# Regex timeout in seconds (requires Python 3.10+ or regex library)
REGEX_TIMEOUT_SECONDS = 5

# Display configuration
MAX_FINDINGS_DISPLAY = 10
MAX_RISK_SCORE = 100

# Severity weights for risk calculation
class Severity(Enum):
    CRITICAL = 25
    HIGH = 15
    MEDIUM = 5
    LOW = 1

# ═══════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def clear_screen() -> None:
    """Clear the terminal screen safely using ANSI escape codes."""
    # SECURITY FIX: Replaced os.system() with ANSI escape sequences to prevent command injection
    if sys.platform == 'win32':
        os.system('cls')  # Windows still needs this, but input is not user-controlled
    else:
        # Use ANSI escape code for Unix-like systems
        print('\033[2J\033[H', end='')

def print_colored(text: str, color: str = Colors.END) -> None:
    """Print colored text to the terminal."""
    print(f"{color}{text}{Colors.END}")

def spinner(message: str = "Processing", duration: float = 1.5) -> None:
    """Display an animated spinner for the specified duration."""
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
    """Display a progress bar."""
    if total <= 0:
        raise ValueError("total must be a positive integer")
    percent = current / total
    filled = int(width * percent)
    bar = '█' * filled + '░' * (width - filled)
    sys.stdout.write(f'\r{Colors.GREEN}  {label}: [{bar}] {percent*100:.0f}%{Colors.END}')
    sys.stdout.flush()
    if current == total:
        print()

def print_box(title: str, content: List[str], color: str = Colors.CYAN) -> None:
    """Print a formatted box with title and content."""
    width = max(len(title), max((len(line) for line in content), default=0)) + 4
    print(f"{color}╔{'═' * width}╗")
    print(f"║  {title.center(width - 2)}║")
    print(f"╠{'═' * width}╣")
    for line in content:
        print(f"║  {line.ljust(width - 2)}║")
    print(f"╚{'═' * width}╝{Colors.END}")

def sanitize_input(user_input: str) -> str:
    """
    Sanitize user input to prevent injection attacks.
    
    Removes null bytes and control characters that could be used for attacks.
    """
    if '\x00' in user_input:
        raise ValueError("Null bytes are not allowed in input")
    
    # Remove control characters except newline and tab
    sanitized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', user_input)
    return sanitized.strip()

def validate_file_path(filepath: str) -> Optional[int]:
    """
    Validate and sanitize file path to prevent path traversal attacks.
    
    SECURITY FIX: Returns file descriptor instead of path to prevent TOCTOU race condition.
    
    Args:
        filepath: Path to validate
        
    Returns:
        File descriptor if valid, None if rejected
    """
    if not filepath:
        return None

    # Sanitize input
    try:
        filepath = sanitize_input(filepath)
    except ValueError:
        print(f"\n  {Colors.RED}✗ Security: Invalid characters in path{Colors.END}")
        return None

    # Resolve to absolute path and normalize
    try:
        canonical_path = os.path.realpath(os.path.abspath(filepath))
    except (OSError, ValueError):
        return None

    # Check for symlinks (reject them to prevent symlink attacks)
    if os.path.islink(filepath):
        print(f"\n  {Colors.RED}✗ Security: Symbolic links are not allowed{Colors.END}")
        return None

    # Security: Allowed directories for file scanning
    allowed_dirs = [
        os.path.abspath('.'),
        os.path.expanduser('~'),
    ]

    # Check if the path is within allowed directories
    is_allowed = any(
        canonical_path.startswith(os.path.realpath(allowed_dir))
        for allowed_dir in allowed_dirs
    )

    if not is_allowed:
        print(f"\n  {Colors.RED}✗ Security: Path outside allowed directories{Colors.END}")
        print(f"  {Colors.DIM}Allowed: current directory and user home{Colors.END}")
        return None

    # Verify it's a file (not directory)
    if not os.path.isfile(canonical_path):
        return None

    # Check file size before opening
    file_size = os.path.getsize(canonical_path)
    if file_size > MAX_FILE_SIZE_BYTES:
        print(f"\n  {Colors.RED}✗ File too large: {file_size / (1024*1024):.1f} MB (max: {MAX_FILE_SIZE_BYTES / (1024*1024):.0f} MB){Colors.END}")
        return None

    if file_size == 0:
        print(f"\n  {Colors.YELLOW}⚠ Warning: File is empty{Colors.END}")
        return None

    # SECURITY FIX: Open file and return descriptor to prevent TOCTOU
    try:
        # Use O_RDONLY and O_NOFOLLOW to prevent following symlinks
        flags = os.O_RDONLY
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        fd = os.open(canonical_path, flags)
        return fd
    except (OSError, PermissionError) as e:
        print(f"\n  {Colors.RED}✗ Cannot open file: {e}{Colors.END}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY SCANNER ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# PERFORMANCE FIX: Pre-compile all regex patterns at module level
# SECURITY FIX: Improved patterns to prevent catastrophic backtracking

_SECRET_PATTERNS_RAW = {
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
    "Generic API Key": r'(?i)(?:api[_\-]?key|apikey|api_secret)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,100})',
    # SECURITY FIX: Improved password pattern with upper bound to prevent ReDoS
    "Generic Password": r'(?i)(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?([^\s"\']{8,100})',
    "Generic Secret": r'(?i)(?:secret|token)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,100})',
    "Private Key": r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
    "Database URL": r'(?:mysql|postgres|mongodb|redis):\/\/[^\s"\']+',
}

# Compile all patterns
SECRET_PATTERNS = {name: re.compile(pattern) for name, pattern in _SECRET_PATTERNS_RAW.items()}

# Safe hosts that are allowed to use HTTP
SAFE_HOSTS = frozenset(['localhost', '127.0.0.1', '0.0.0.0', 'example.com', 'test.com'])

class Finding:
    """Represents a security finding."""
    
    def __init__(self, severity: Severity, title: str, description: str, 
                 location: str = "", cwe: str = "", fix: str = ""):
        self.severity = severity
        self.title = title
        self.description = description
        self.location = location
        self.cwe = cwe
        self.fix = fix

class ScanResult:
    """Represents the results of a security scan."""
    
    def __init__(self):
        self.findings: List[Finding] = []
        self.risk_score: int = 0
        self.critical: int = 0
        self.high: int = 0
        self.medium: int = 0
        self.low: int = 0
    
    def add_finding(self, finding: Finding) -> None:
        """Add a finding and update severity counts."""
        self.findings.append(finding)
        
        if finding.severity == Severity.CRITICAL:
            self.critical += 1
        elif finding.severity == Severity.HIGH:
            self.high += 1
        elif finding.severity == Severity.MEDIUM:
            self.medium += 1
        elif finding.severity == Severity.LOW:
            self.low += 1
    
    def calculate_risk_score(self) -> None:
        """Calculate the overall risk score based on findings."""
        score = (
            self.critical * Severity.CRITICAL.value +
            self.high * Severity.HIGH.value +
            self.medium * Severity.MEDIUM.value +
            self.low * Severity.LOW.value
        )
        self.risk_score = min(MAX_RISK_SCORE, score)

def scan_secrets(lines: List[str], filename: str) -> List[Finding]:
    """
    Scan for hardcoded secrets in the content.
    
    PERFORMANCE FIX: Uses pre-compiled patterns and processes line-by-line.
    """
    findings = []
    
    for line_num, line in enumerate(lines, 1):
        # SECURITY FIX: Skip very long lines to prevent ReDoS
        if len(line) > MAX_LINE_LENGTH:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Line Too Long",
                description=f"Line {line_num} exceeds maximum length and was skipped",
                location=f"{filename}:{line_num}",
                cwe="",
                fix="Split long lines for better security scanning"
            ))
            continue
        
        for pattern_name, compiled_pattern in SECRET_PATTERNS.items():
            try:
                matches = compiled_pattern.finditer(line)
                for match in matches:
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title=f"Hardcoded {pattern_name}",
                        description=f"Found potential {pattern_name} in source code",
                        location=f"{filename}:{line_num}",
                        cwe="CWE-798",
                        fix="Use environment variables or secure secret management"
                    ))
            except Exception as e:
                # Handle any regex errors gracefully
                print(f"  {Colors.YELLOW}[WARN] Regex error on line {line_num}: {e}{Colors.END}")
                continue
    
    return findings

def scan_http_urls(lines: List[str], filename: str) -> List[Finding]:
    """
    Scan for unencrypted HTTP URLs.
    
    SECURITY FIX: Uses urllib.parse for proper URL parsing.
    """
    findings = []
    http_pattern = re.compile(r'http://[^\s"\'<>]+')
    
    for line_num, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_LENGTH:
            continue
            
        matches = http_pattern.finditer(line)
        for match in matches:
            url = match.group(0)
            
            # SECURITY FIX: Use proper URL parsing
            try:
                parsed = urlparse(url)
                host = parsed.hostname or parsed.netloc.split(':')[0]
            except Exception:
                # Fallback to simple parsing if urlparse fails
                host = url.split('/')[2].split(':')[0] if len(url.split('/')) > 2 else ''
            
            if host not in SAFE_HOSTS and not host.endswith('.local'):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Unencrypted HTTP Connection",
                    description=f"Insecure HTTP URL found: {url[:50]}...",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-319",
                    fix="Use HTTPS instead of HTTP"
                ))
    return findings

def scan_sql_injection(lines: List[str], filename: str) -> List[Finding]:
    """Scan for potential SQL injection vulnerabilities."""
    findings = []
    patterns = [
        re.compile(r'(?i)(?:select|insert|update|delete|drop)\s+.*\+\s*["\']'),
        re.compile(r'(?i)(?:select|insert|update|delete)\s+.*\$\{'),
        re.compile(r'(?i)f["\'](?:select|insert|update|delete)'),
    ]
    
    for line_num, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_LENGTH:
            continue
            
        for pattern in patterns:
            if pattern.search(line):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Potential SQL Injection",
                    description="Dynamic SQL query construction detected",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-89",
                    fix="Use parameterized queries"
                ))
                break
    return findings

def scan_missing_auth(content: str, filename: str) -> List[Finding]:
    """Scan for missing authentication in API configurations."""
    content_lower = content.lower()
    
    has_api = 'api' in content_lower or 'endpoint' in content_lower
    has_auth = any(x in content_lower for x in ['auth', 'token', 'bearer', 'apikey', 'api_key'])
    
    if has_api and not has_auth:
        return [Finding(
            severity=Severity.HIGH,
            title="Missing Authentication",
            description="API configuration without visible authentication",
            location=filename,
            cwe="CWE-306",
            fix="Add authentication mechanism"
        )]
    return []

def run_scan(file_descriptor: int, filename: str, verbose: bool = False) -> Optional[ScanResult]:
    """
    Run security scan on a file.
    
    SECURITY FIX: Takes file descriptor instead of path to prevent TOCTOU.
    PERFORMANCE FIX: Splits content once and reuses across all scanners.
    
    Args:
        file_descriptor: File descriptor from validate_file_path()
        filename: Name of the file (for display purposes)
        verbose: If True, print detailed scan progress
        
    Returns:
        ScanResult object or None if scan fails
    """
    result = ScanResult()

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Scanning: {filename}{Colors.END}")

    try:
        # Read from file descriptor
        with os.fdopen(file_descriptor, 'r', encoding='utf-8') as f:
            content = f.read()
    except UnicodeDecodeError:
        # Fallback for binary or non-UTF8 files
        try:
            os.lseek(file_descriptor, 0, os.SEEK_SET)  # Reset to beginning
            with os.fdopen(file_descriptor, 'r', encoding='latin-1') as f:
                content = f.read()
            print(f"  {Colors.YELLOW}[WARN] File not UTF-8, using latin-1 fallback{Colors.END}")
        except Exception as e:
            print(f"\n  {Colors.RED}✗ Failed to read file: {e}{Colors.END}")
            return None
    except (IOError, OSError, PermissionError) as e:
        print(f"\n  {Colors.RED}✗ Failed to read file: {e}{Colors.END}")
        return None

    # SECURITY FIX: Normalize unicode to prevent encoding-based bypasses
    content = unicodedata.normalize('NFC', content)

    # PERFORMANCE FIX: Split content once and reuse
    lines = content.split('\n')

    # Run all scans
    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running secret scan...{Colors.END}")
    for finding in scan_secrets(lines, filename):
        result.add_finding(finding)

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running HTTP URL scan...{Colors.END}")
    for finding in scan_http_urls(lines, filename):
        result.add_finding(finding)

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running SQL injection scan...{Colors.END}")
    for finding in scan_sql_injection(lines, filename):
        result.add_finding(finding)

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Running auth scan...{Colors.END}")
    for finding in scan_missing_auth(content, filename):
        result.add_finding(finding)

    # Calculate risk score
    result.calculate_risk_score()

    if verbose:
        print(f"  {Colors.DIM}[DEBUG] Found {len(result.findings)} issues, risk score: {result.risk_score}{Colors.END}")

    return result

# ═══════════════════════════════════════════════════════════════════════════════
# INTERACTIVE MENU
# ═══════════════════════════════════════════════════════════════════════════════

def show_main_menu() -> str:
    """Display the main menu and get user choice."""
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

def get_file_input() -> Optional[Tuple[int, str]]:
    """
    Get file path from user and validate it.
    
    Returns:
        Tuple of (file_descriptor, filename) if valid, None otherwise
    """
    print(f"\n{Colors.CYAN}  Enter path to workflow file:{Colors.END}")
    print(f"  {Colors.DIM}(Supports: .json, .yaml, .yml){Colors.END}\n")
    filepath = input(f"  {Colors.BOLD}Path: {Colors.END}").strip()
    
    if not filepath:
        print(f"\n  {Colors.RED}✗ No path provided{Colors.END}")
        return None
    
    # Validate and get file descriptor
    fd = validate_file_path(filepath)
    if fd is None:
        return None
    
    filename = os.path.basename(filepath)
    print(f"\n  {Colors.GREEN}✓ File validated: {filename}{Colors.END}")
    return (fd, filename)

def display_dry_run(filepath: str) -> None:
    """Display dry run preview."""
    clear_screen()
    print(BANNER_DRY_RUN)
    
    try:
        file_size = os.path.getsize(filepath) / 1024
        filename = os.path.basename(filepath)
    except OSError:
        print(f"\n  {Colors.RED}✗ Cannot access file{Colors.END}")
        return
    
    print(f"""
{Colors.BOLD}╔════════════════════════════════════════════════════════════════════╗
║                    🧪 DRY RUN PREVIEW                              ║
╠════════════════════════════════════════════════════════════════════╣{Colors.END}
{Colors.CYAN}║  File:   {filename[:50].ljust(50)}         ║
║  Size:   {f'{file_size:.1f} KB'.ljust(50)}         ║{Colors.END}
{Colors.GREEN}║                                                                    ║
║  Would scan for:                                                   ║
║    ✓ Hardcoded secrets (20+ patterns)                             ║
║    ✓ Unencrypted HTTP URLs                                        ║
║    ✓ SQL injection vulnerabilities                                ║
║    ✓ Missing authentication                                       ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
    
  {Colors.YELLOW}Remove --dry-run flag to execute actual scan{Colors.END}
""")

def display_results(result: ScanResult, filename: str) -> None:
    """Display scan results."""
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
{Colors.CYAN}║  File:       {filename[:45].ljust(45)}        ║{Colors.END}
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
            sev_name = finding.severity.name
            sev_color = Colors.RED if finding.severity == Severity.CRITICAL else Colors.YELLOW if finding.severity == Severity.HIGH else Colors.CYAN
            print(f"  {sev_color}[{sev_name}]{Colors.END} {finding.title}")
            print(f"           {Colors.DIM}Location: {finding.location}{Colors.END}")
            print(f"           {Colors.DIM}Fix: {finding.fix}{Colors.END}\n")
        if len(result.findings) > MAX_FINDINGS_DISPLAY:
            print(f"  {Colors.DIM}... and {len(result.findings) - MAX_FINDINGS_DISPLAY} more findings{Colors.END}\n")

def run_demo() -> None:
    """Run a demo scan with the sample file."""
    clear_screen()
    print(BANNER_SCAN)
    print(f"\n{Colors.CYAN}  🧪 Running demo with sample vulnerable workflow...{Colors.END}\n")

    sample_file = "examples/sample_workflow.json"
    
    if not os.path.exists(sample_file):
        print(f"\n  {Colors.RED}✗ Sample file not found: {sample_file}{Colors.END}")
        return

    spinner("Scanning", 2)
    
    fd = validate_file_path(sample_file)
    if fd is None:
        print(f"\n  {Colors.RED}✗ Demo scan failed - cannot validate sample file{Colors.END}")
        return
    
    result = run_scan(fd, os.path.basename(sample_file))
    if result:
        display_results(result, sample_file)
    else:
        print(f"\n  {Colors.RED}✗ Demo scan failed{Colors.END}")

def show_help() -> None:
    """Display help information."""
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
║    --dry-run   Preview without scanning                            ║
║    --verbose   Show detailed output                                ║
║    --debug     Enable debug mode                                   ║
║                                                                    ║
║  EXAMPLES:                                                         ║
║    python cli.py scan workflow.json                                ║
║    python cli.py scan workflow.json --dry-run                      ║
║    python cli.py scan workflow.json --verbose                      ║
║                                                                    ║{Colors.END}
{Colors.BOLD}╚════════════════════════════════════════════════════════════════════╝{Colors.END}
""")
    input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")

# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    """Main entry point for the application."""
    parser = argparse.ArgumentParser(description="Secure Automation Audit - Security Scanner")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    
    subparsers = parser.add_subparsers(dest="command")
    
    scan_parser = subparsers.add_parser("scan", help="Scan a workflow file")
    scan_parser.add_argument("file", help="File to scan")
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
            
            fd = validate_file_path(args.file)
            if fd is None:
                print(f"\n  {Colors.RED}✗ Scan failed - check file path{Colors.END}")
                sys.exit(1)
            
            result = run_scan(fd, os.path.basename(args.file), args.verbose or args.debug)
            if result:
                display_results(result, args.file)
            else:
                print(f"\n  {Colors.RED}✗ Scan failed{Colors.END}")
                sys.exit(1)
        return
    
    # Interactive mode
    while True:
        choice = show_main_menu()
        
        if choice == "1":
            file_info = get_file_input()
            if file_info:
                fd, filename = file_info
                spinner("Scanning", 2)
                result = run_scan(fd, filename)
                if result:
                    display_results(result, filename)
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
            file_info = get_file_input()
            if file_info:
                fd, filename = file_info
                print(f"\n{Colors.YELLOW}  🔧 DEBUG MODE{Colors.END}\n")
                result = run_scan(fd, filename, verbose=True)
                if result:
                    display_results(result, filename)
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
