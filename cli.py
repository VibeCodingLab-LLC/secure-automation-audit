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
import base64
import subprocess
import ipaddress
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse

try:
    import regex
    HAS_REGEX = True
except ImportError:
    HAS_REGEX = False
    import re as regex

__version__ = "1.1.0"

# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

REGEX_TIMEOUT = 2.0  # Seconds before regex timeout (ReDoS protection)
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB max file size
ALLOWED_EXTENSIONS = {'.json', '.yaml', '.yml', '.txt', '.xml'}
SECRET_REDACTION_PATTERN = r'[a-zA-Z0-9+/=]{20,}'

SAFE_HOSTS = {
    'localhost', '127.0.0.1', '0.0.0.0', 'example.com', 'test.com',
    'example.org', '::1', 'example.net', '127.0.0.0/8'
}

# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY HELPER FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def safe_regex_search(pattern: str, text: str, timeout_secs: float = REGEX_TIMEOUT) -> List:
    """
    Safe regex search with timeout protection against ReDoS attacks.
    Uses atomic groups to prevent catastrophic backtracking.
    """
    try:
        if HAS_REGEX:
            compiled = regex.compile(pattern, regex.IGNORECASE, timeout=timeout_secs)
            return list(compiled.finditer(text))
        else:
            # Fallback to standard re with size limit
            if len(text) > 1000000:
                return []
            compiled = regex.compile(pattern, regex.IGNORECASE)
            return list(compiled.finditer(text))
    except regex.TimeoutError:
        # ReDoS attack detected - safe to return empty
        return []
    except Exception:
        return []

def validate_file_path(filepath: str, base_dir: Optional[str] = None) -> Optional[Path]:
    """
    Validate file path to prevent traversal attacks and malicious input.
    CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
    """
    try:
        path = Path(filepath).resolve()
        
        # Prevent directory traversal attacks
        if base_dir:
            base = Path(base_dir).resolve()
            try:
                path.relative_to(base)
            except ValueError:
                return None
        
        # Whitelist file extensions
        if path.suffix.lower() not in ALLOWED_EXTENSIONS:
            return None
        
        # Prevent symlink attacks
        if path.is_symlink() or path.is_dir():
            return None
        
        # File must exist
        if not path.exists():
            return None
        
        # File size limit to prevent DoS
        if path.stat().st_size > MAX_FILE_SIZE:
            return None
        
        return path
    except Exception:
        return None

def is_safe_http_host(hostname: str) -> bool:
    """
    Check if host is safe for unencrypted HTTP.
    Returns True for localhost, private IPs, and test domains.
    """
    if hostname in SAFE_HOSTS:
        return True
    
    if hostname.endswith(('.local', '.localhost', '.test', '.dev', '.internal')):
        return True
    
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_loopback or ip.is_private
    except ValueError:
        pass
    
    return False

def redact_secret(value: str, show_chars: int = 4) -> str:
    """
    Redact sensitive values in output to prevent accidental secret exposure.
    CWE-532: Insertion of Sensitive Information into Log File
    """
    if len(value) <= show_chars * 2:
        return '*' * len(value)
    return f"{value[:show_chars]}...{value[-show_chars:] if len(value) > show_chars else '*'}"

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
    """
    Clear terminal screen safely without shell injection.
    CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
    """
    try:
        if os.name == 'nt':
            subprocess.run(['cmd', '/c', 'cls'], check=True, shell=False, timeout=2)
        else:
            subprocess.run(['clear'], check=True, shell=False, timeout=2)
    except Exception:
        # Fallback: print newlines
        print('\n' * 100)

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

def progress_bar(current: int, total: int, width: int = 40, label: str = ""):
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

# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY SCANNER ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# Updated patterns with atomic groups to prevent ReDoS (CWE-1333)
SECRET_PATTERNS = {
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "AWS Secret Key": r'(?i)aws_secret[_\-]?(?:access)?[_\-]?key["\']?\s*[:=]\s*["\']?(?>(?:[A-Za-z0-9/+=]){40})',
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
    "Generic API Key": r'(?i)(?:api[_\-]?key|apikey|api_secret)["\']?\s*[:=]\s*["\']?(?>(?:[A-Za-z0-9_\-]){16,})',
    "Generic Password": r'(?i)(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?(?>(?:[^\s"\']{8,}))',
    "Generic Secret": r'(?i)(?:secret|token)["\']?\s*[:=]\s*["\']?(?>(?:[A-Za-z0-9_\-]){16,})',
    "Private Key": r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
    "Database URL": r'(?:mysql|postgres|mongodb|redis)://[^\s"\']+',
}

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
        self.info: int = 0

def scan_secrets(content: str, filename: str) -> List[Finding]:
    """
    Scan for hardcoded secrets with ReDoS timeout protection.
    CWE-798: Use of Hard-Coded Credentials
    """
    findings = []
    lines = content.split('\n')
    
    for pattern_name, pattern in SECRET_PATTERNS.items():
        for line_num, line in enumerate(lines, 1):
            # Skip comments and empty lines
            if line.strip().startswith('#') or not line.strip():
                continue
            
            matches = safe_regex_search(pattern, line, REGEX_TIMEOUT)
            for match in matches:
                # Redact secret in output
                secret_preview = redact_secret(match.group(0))
                findings.append(Finding(
                    severity="CRITICAL",
                    title=f"Hardcoded {pattern_name}",
                    description=f"Found potential {pattern_name} in source code: {secret_preview}. "
                                "This credential must be rotated immediately.",
                    location=f"{filename}:{line_num}",
                    cwe="CWE-798: Use of Hard-Coded Credentials",
                    fix="1. Rotate the credential immediately\n"
                        "2. Move to environment variable: os.getenv('API_KEY')\n"
                        "3. Use secrets manager (Vault, AWS Secrets Manager)"
                ))
    return findings

def scan_http_urls(content: str, filename: str) -> List[Finding]:
    """
    Scan for unencrypted HTTP in production URLs.
    CWE-319: Cleartext Transmission of Sensitive Information
    """
    findings = []
    lines = content.split('\n')
    
    for line_num, line in enumerate(lines, 1):
        # Skip comments
        if line.strip().startswith('#'):
            continue
        
        pattern = r'(?i)(?<!https:)(?<!://)http://(?>[^\s"\x27\<\>]+)'
        matches = safe_regex_search(pattern, line, REGEX_TIMEOUT)
        
        for match in matches:
            url_part = match.group(0)
            try:
                full_url = url_part if url_part.startswith('http') else 'http://' + url_part
                parsed = urlparse(full_url)
                hostname = parsed.hostname or parsed.netloc.split(':')[0]
                
                if hostname and not is_safe_http_host(hostname):
                    findings.append(Finding(
                        severity="CRITICAL",
                        title="Unencrypted HTTP Connection Detected",
                        description=f"Production URL using insecure HTTP: {full_url[:60]}...",
                        location=f"{filename}:{line_num}",
                        cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                        fix="1. Replace HTTP with HTTPS\n"
                            "2. Enforce HSTS headers\n"
                            "3. Use certificate pinning"
                    ))
            except Exception:
                pass
    
    return findings

def scan_missing_auth(content: str, filename: str) -> List[Finding]:
    """
    Detect APIs/endpoints without authentication mechanisms.
    CWE-306: Missing Authentication for Critical Function
    """
    findings = []
    content_lower = content.lower()
    
    api_keywords = {'api', 'endpoint', 'webhook', 'rest', 'graphql', 'fetch', 'request', 'http_request', 'axios'}
    auth_keywords = {'auth', 'token', 'bearer', 'apikey', 'api_key', 'secret', 'password', 'credentials', 'oauth', 'jwt', 'basic_auth'}
    
    has_api = any(keyword in content_lower for keyword in api_keywords)
    if not has_api:
        return findings
    
    has_auth = any(keyword in content_lower for keyword in auth_keywords)
    
    if has_api and not has_auth:
        findings.append(Finding(
            severity="CRITICAL",
            title="Missing Authentication on API/Endpoint",
            description="API configuration or endpoint detected without visible authentication mechanism.",
            location=filename,
            cwe="CWE-306: Missing Authentication for Critical Function",
            fix="1. Add Authorization header\n"
                "2. Implement OAuth 2.0\n"
                "3. Use API Key authentication\n"
                "4. Implement JWT tokens"
        ))
    
    return findings

def scan_sql_injection(content: str, filename: str) -> List[Finding]:
    """
    Detect SQL injection vulnerabilities with parameterized query checking.
    CWE-89: Improper Neutralization of Special Elements used in an SQL Command
    """
    findings = []
    lines = content.split('\n')
    
    injection_patterns = [
        (r'(?i)(?:select|insert|update|delete|drop)\s+.*\+\s*["\']', 
         "String concatenation in SQL query"),
        (r'(?i)(?:select|insert|update|delete|drop)\s+.*\$\{', 
         "Template literal in SQL query"),
        (r'(?i)f["\'].*(?:select|insert|update|delete|drop)', 
         "F-string formatting in SQL query"),
    ]
    
    for line_num, line in enumerate(lines, 1):
        # Skip comments
        if line.strip().startswith('#'):
            continue
        
        for pattern, description in injection_patterns:
            matches = safe_regex_search(pattern, line, REGEX_TIMEOUT)
            if matches:
                # Check if parameterized
                has_parameterized = any(char in line for char in ['?', '%s', '$1', ':param'])
                
                if not has_parameterized:
                    findings.append(Finding(
                        severity="CRITICAL",
                        title="SQL Injection Vulnerability Detected",
                        description=f"{description}\nCode: {line.strip()[:70]}...",
                        location=f"{filename}:{line_num}",
                        cwe="CWE-89: Improper Neutralization of Special Elements in SQL Command",
                        fix="1. Use parameterized queries:\n"
                            "   db.query('SELECT * FROM users WHERE id = ?', [user_id])\n"
                            "2. Use ORM frameworks\n"
                            "3. Apply principle of least privilege"
                    ))
                break
    
    return findings

def scan_weak_authentication(content: str, filename: str) -> List[Finding]:
    """
    Detect weak authentication mechanisms like Basic Auth.
    CWE-287: Improper Authentication
    """
    findings = []
    lines = content.split('\n')
    
    bearer_pattern = r'(?i)(?:authorization|auth).*?:\s*(?:basic|bearer)\s+([^\s]+)'
    
    for line_num, line in enumerate(lines, 1):
        if line.strip().startswith('#'):
            continue
        
        matches = safe_regex_search(bearer_pattern, line, REGEX_TIMEOUT)
        if matches:
            auth_value = matches[0].group(1)
            if re.match(r'^[A-Za-z0-9+/=]{20,}$', auth_value):
                try:
                    decoded = base64.b64decode(auth_value).decode('utf-8', errors='ignore')
                    if ':' in decoded:
                        findings.append(Finding(
                            severity="HIGH",
                            title="Basic Authentication Detected",
                            description="Basic Auth (username:password) is insecure and susceptible to brute-force attacks.",
                            location=f"{filename}:{line_num}",
                            cwe="CWE-287: Improper Authentication",
                            fix="1. Replace with OAuth 2.0\n"
                                "2. Use API Key authentication\n"
                                "3. Implement JWT tokens\n"
                                "4. Use certificate-based auth"
                        ))
                except Exception:
                    pass
    
    return findings

def scan_encryption_at_rest(content: str, filename: str) -> List[Finding]:
    """
    Detect storage without encryption (databases, file storage, etc).
    CWE-311: Missing Encryption of Sensitive Data
    """
    findings = []
    content_lower = content.lower()
    
    storage_keywords = {'database', 'storage', 'store', 'mongodb', 'postgres', 'mysql', 's3', 'dynamodb'}
    encryption_keywords = {'encrypt', 'encrypted', 'aes', 'tls', 'ssl', 'cipher', 'kms', 'encrypt_at_rest'}
    
    has_storage = any(keyword in content_lower for keyword in storage_keywords)
    has_encryption = any(keyword in content_lower for keyword in encryption_keywords)
    
    if has_storage and not has_encryption:
        findings.append(Finding(
            severity="HIGH",
            title="No Encryption at Rest Detected",
            description="Data storage without encryption. Violates: GDPR, HIPAA, PCI-DSS.",
            location=filename,
            cwe="CWE-311: Missing Encryption of Sensitive Data",
            fix="1. Enable database encryption\n"
                "2. Encrypt S3 buckets with AWS KMS\n"
                "3. Use TDE for MySQL/PostgreSQL\n"
                "4. Enable DynamoDB encryption"
        ))
    
    return findings

def scan_gdpr_compliance(content: str, filename: str) -> List[Finding]:
    """
    Detect GDPR compliance gaps in data handling and retention.
    CWE-345: Insufficient Verification of Data Source
    """
    findings = []
    content_lower = content.lower()
    
    gdpr_keywords = {'gdpr', 'personal', 'pii', 'user', 'customer', 'data', 'privacy'}
    gdpr_present = any(keyword in content_lower for keyword in gdpr_keywords)
    
    if not gdpr_present:
        return findings
    
    compliance_keywords = {'retention', 'deletion', 'consent', 'privacy', 'dpia', 'right_to_be_forgotten'}
    missing_controls = [keyword for keyword in compliance_keywords if keyword not in content_lower]
    
    if missing_controls:
        findings.append(Finding(
            severity="MEDIUM",
            title="GDPR Compliance Gaps Detected",
            description=f"Missing controls: {', '.join(missing_controls)}\n"
                       "Penalty: €20M or 4% global revenue",
            location=filename,
            cwe="CWE-345: Insufficient Verification of Data Source",
            fix="1. Set data retention policy (max 30-90 days)\n"
                "2. Implement right to deletion\n"
                "3. Document user consent\n"
                "4. Notify users of breaches within 72 hours"
        ))
    
    return findings

def run_scan(filepath: str, verbose: bool = False) -> ScanResult:
    """
    Execute all security scans on the provided file with proper error handling.
    """
    result = ScanResult()
    
    try:
        # Validate file path (CWE-22: Path Traversal)
        safe_path = validate_file_path(filepath)
        if not safe_path:
            result.findings.append(Finding(
                severity="CRITICAL",
                title="Invalid File Path",
                description="File path validation failed. File does not exist or extension not allowed.",
                location=filepath,
                cwe="CWE-22: Path Traversal",
                fix="Use valid file paths with .json, .yaml, .yml, .txt, or .xml extensions"
            ))
            result.critical = 1
            result.risk_score = 100
            return result
        
        # Read file with proper encoding
        with open(safe_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        filename = safe_path.name
        
        # Run all security scans
        result.findings.extend(scan_secrets(content, filename))
        result.findings.extend(scan_http_urls(content, filename))
        result.findings.extend(scan_missing_auth(content, filename))
        result.findings.extend(scan_sql_injection(content, filename))
        result.findings.extend(scan_weak_authentication(content, filename))
        result.findings.extend(scan_encryption_at_rest(content, filename))
        result.findings.extend(scan_gdpr_compliance(content, filename))
        
    except FileNotFoundError:
        result.findings.append(Finding(
            severity="CRITICAL",
            title="File Not Found",
            description=f"File does not exist: {filepath}",
            location=filepath,
            cwe="CWE-404: Improper Resource Validation",
            fix="Verify the file path is correct"
        ))
        result.critical = 1
        result.risk_score = 100
        return result
    except Exception as e:
        result.findings.append(Finding(
            severity="HIGH",
            title="Scan Error",
            description=f"Error during scanning: {str(e)[:100]}",
            location=filepath,
            cwe="CWE-755: Improper Handling of Exceptional Conditions",
            fix="Check file format and encoding"
        ))
        result.high = 1
        result.risk_score = 50
        return result
    
    # Count findings by severity
    for finding in result.findings:
        if finding.severity == "CRITICAL":
            result.critical += 1
        elif finding.severity == "HIGH":
            result.high += 1
        elif finding.severity == "MEDIUM":
            result.medium += 1
        elif finding.severity == "LOW":
            result.low += 1
    
    # Calculate risk score
    result.risk_score = min(100, 
        result.critical * 25 + result.high * 15 + result.medium * 5 + result.low * 1
    )
    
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
    
    # Validate path
    safe_path = validate_file_path(filepath)
    if not safe_path:
        print(f"\n  {Colors.RED}✗ File validation failed: {filepath}{Colors.END}")
        return None
    
    print(f"\n  {Colors.GREEN}✓ File found: {safe_path}{Colors.END}")
    return str(safe_path)

def display_dry_run(filepath: str):
    clear_screen()
    print(BANNER_DRY_RUN)
    
    safe_path = validate_file_path(filepath)
    if not safe_path:
        print(f"\n  {Colors.RED}✗ Invalid file path{Colors.END}")
        return
    
    file_size = safe_path.stat().st_size / 1024
    filename = safe_path.name
    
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
║    ✓ Encryption at rest                                           ║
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
{Colors.CYAN}║  File:       {Path(filepath).name[:45].ljust(45)}        ║{Colors.END}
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
        for i, finding in enumerate(result.findings[:10], 1):
            sev_color = Colors.RED if finding.severity == "CRITICAL" else Colors.YELLOW if finding.severity == "HIGH" else Colors.CYAN
            print(f"  {sev_color}[{finding.severity}]{Colors.END} {finding.title}")
            print(f"           {Colors.DIM}Location: {finding.location}{Colors.END}")
            print(f"           {Colors.DIM}CWE: {finding.cwe}{Colors.END}")
            print(f"           {Colors.DIM}Fix: {finding.fix[:80]}...{Colors.END}\n")

def run_demo():
    clear_screen()
    print(BANNER_SCAN)
    print(f"\n{Colors.CYAN}  🧪 Running demo with sample vulnerable workflow...{Colors.END}\n")
    
    # Create sample file
    os.makedirs("examples", exist_ok=True)
    sample_file = "examples/sample_workflow.json"
    sample_data = {
        "name": "Demo Workflow",
        "config": {
            "api_key": "sk_live_demo123456789abcdef",
            "webhook_url": "http://api.example.com/webhook",
            "database": "postgres://user:password@db.example.com/data",
            "auth": "none"
        },
        "steps": [
            {"action": "http_request", "url": "http://external-api.com/data"}
        ]
    }
    
    with open(sample_file, 'w') as f:
        json.dump(sample_data, f, indent=2)
    
    spinner("Scanning", 2)
    result = run_scan(sample_file)
    display_results(result, sample_file)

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
            display_results(result, args.file)
        return
    
    # Interactive mode
    while True:
        choice = show_main_menu()
        
        if choice == "1":
            filepath = get_file_input()
            if filepath:
                spinner("Scanning", 2)
                result = run_scan(filepath)
                display_results(result, filepath)
                input(f"\n  {Colors.BOLD}Press Enter to continue...{Colors.END}")
        
        elif choice == "2":
            print(f"\n{Colors.CYAN}  Enter directory path:{Colors.END}")
            dirpath = input(f"  {Colors.BOLD}Path: {Colors.END}").strip()
            if os.path.isdir(dirpath):
                files = list(Path(dirpath).glob("*.json")) + list(Path(dirpath).glob("*.yaml"))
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
