"""
Test suite for secure-automation-audit scanner.

Tests cover:
- Security vulnerability detection
- Input validation and sanitization
- Path traversal prevention
- Edge cases and error handling
"""

import os
import sys
import tempfile
import pytest
from pathlib import Path

# Add parent directory to path to import cli module
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli import (
    scan_secrets, scan_http_urls, scan_sql_injection, scan_missing_auth,
    validate_file_path, sanitize_input, Severity, Finding, ScanResult
)


class TestSecretScanning:
    """Test secret detection functionality."""
    
    def test_aws_key_detection(self):
        """Test detection of AWS access keys."""
        lines = ["aws_access_key = AKIAIOSFODNN7EXAMPLE"]
        findings = scan_secrets(lines, "test.json")
        assert len(findings) > 0
        assert any("AWS" in f.title for f in findings)
        assert findings[0].severity == Severity.CRITICAL
    
    def test_stripe_key_detection(self):
        """Test detection of Stripe API keys."""
        lines = ["stripe_key = EXAMPLE_sk_live_FAKE1234567890abcdef"]
        findings = scan_secrets(lines, "test.json")
        assert len(findings) > 0
        assert any("Stripe" in f.title for f in findings)
    
    def test_github_token_detection(self):
        """Test detection of GitHub tokens."""
        lines = ["token = ghp_1234567890abcdefghijklmnopqrstuvwxyz"]
        findings = scan_secrets(lines, "test.json")
        assert len(findings) > 0
        assert any("GitHub" in f.title for f in findings)
    
    def test_password_detection(self):
        """Test detection of hardcoded passwords."""
        lines = ['password = "SuperSecret123"']
        findings = scan_secrets(lines, "test.json")
        assert len(findings) > 0
        assert any("Password" in f.title for f in findings)
    
    def test_no_false_positives_on_safe_content(self):
        """Test that safe content doesn't trigger false positives."""
        lines = [
            "# This is a comment about API keys",
            "const API_KEY_LENGTH = 32",
            "function validatePassword() { }"
        ]
        findings = scan_secrets(lines, "test.js")
        # Should not find actual secrets in these lines
        assert len(findings) == 0
    
    def test_long_line_handling(self):
        """Test that very long lines are handled safely."""
        long_line = "a" * 20000  # Exceeds MAX_LINE_LENGTH
        lines = [long_line]
        findings = scan_secrets(lines, "test.txt")
        # Should have a warning about line being too long
        assert any("Line Too Long" in f.title for f in findings)


class TestHTTPURLScanning:
    """Test HTTP URL detection functionality."""
    
    def test_http_url_detection(self):
        """Test detection of unencrypted HTTP URLs."""
        lines = ['url = "http://api.example.org/endpoint"']
        findings = scan_http_urls(lines, "test.json")
        assert len(findings) > 0
        assert findings[0].severity == Severity.CRITICAL
        assert "HTTP" in findings[0].title
    
    def test_safe_host_exclusion(self):
        """Test that safe hosts are not flagged."""
        lines = [
            'url = "http://localhost:8080/api"',
            'url = "http://127.0.0.1/test"',
            'url = "http://example.com/demo"'
        ]
        findings = scan_http_urls(lines, "test.json")
        assert len(findings) == 0
    
    def test_https_not_flagged(self):
        """Test that HTTPS URLs are not flagged."""
        lines = ['url = "https://api.production.com/endpoint"']
        findings = scan_http_urls(lines, "test.json")
        assert len(findings) == 0
    
    def test_url_with_userinfo(self):
        """Test proper parsing of URLs with user:pass@host format."""
        lines = ['url = "http://user:pass@malicious.com/api"']
        findings = scan_http_urls(lines, "test.json")
        # Should detect malicious.com, not user:pass@malicious.com
        assert len(findings) > 0


class TestSQLInjectionScanning:
    """Test SQL injection detection functionality."""
    
    def test_string_concatenation_detection(self):
        """Test detection of SQL queries with string concatenation."""
        lines = ['query = "SELECT * FROM users WHERE id = " + \'user_id\'']
        findings = scan_sql_injection(lines, "test.py")
        assert len(findings) > 0
        assert findings[0].severity == Severity.CRITICAL
        assert "SQL Injection" in findings[0].title
    
    def test_template_string_detection(self):
        """Test detection of SQL queries with template strings."""
        lines = ['query = f"DELETE FROM users WHERE id = {user_id}"']
        findings = scan_sql_injection(lines, "test.py")
        assert len(findings) > 0
    
    def test_safe_parameterized_query(self):
        """Test that parameterized queries are not flagged."""
        lines = [
            'query = "SELECT * FROM users WHERE id = ?"',
            'cursor.execute(query, (user_id,))'
        ]
        findings = scan_sql_injection(lines, "test.py")
        assert len(findings) == 0


class TestAuthenticationScanning:
    """Test authentication detection functionality."""
    
    def test_missing_auth_detection(self):
        """Test detection of API configs without authentication."""
        content = """
        {
            "api": {
                "endpoint": "https://api.example.com",
                "timeout": 30
            }
        }
        """
        findings = scan_missing_auth(content, "config.json")
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH
    
    def test_auth_present_not_flagged(self):
        """Test that configs with auth are not flagged."""
        content = """
        {
            "api": {
                "endpoint": "https://api.example.com",
                "auth": {
                    "type": "bearer",
                    "token": "env.API_TOKEN"
                }
            }
        }
        """
        findings = scan_missing_auth(content, "config.json")
        assert len(findings) == 0


class TestInputValidation:
    """Test input validation and sanitization."""
    
    def test_sanitize_input_removes_null_bytes(self):
        """Test that null bytes are rejected."""
        with pytest.raises(ValueError):
            sanitize_input("test\x00file.json")
    
    def test_sanitize_input_removes_control_chars(self):
        """Test that control characters are removed."""
        result = sanitize_input("test\x1b[2Jfile.json")
        assert "\x1b" not in result
        # The [ and other printable chars remain, only control chars removed
        assert "test" in result and "file.json" in result
    
    def test_sanitize_input_strips_whitespace(self):
        """Test that whitespace is stripped."""
        result = sanitize_input("  test.json  \n")
        assert result == "test.json"


class TestPathValidation:
    """Test path validation and security."""
    
    def test_valid_file_in_current_dir(self):
        """Test that files in current directory are allowed."""
        # Create file in current working directory, not in /tmp
        test_file = 'test_temp_file.json'
        with open(test_file, 'w') as f:
            f.write('{"test": "data"}')
        
        try:
            fd = validate_file_path(test_file)
            assert fd is not None
            os.close(fd)
        finally:
            if os.path.exists(test_file):
                os.unlink(test_file)
    
    def test_empty_file_rejected(self):
        """Test that empty files are rejected."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json') as f:
            temp_path = f.name
        
        try:
            fd = validate_file_path(temp_path)
            assert fd is None
        finally:
            os.unlink(temp_path)
    
    def test_nonexistent_file_rejected(self):
        """Test that non-existent files are rejected."""
        fd = validate_file_path("/tmp/nonexistent_file_12345.json")
        assert fd is None
    
    def test_directory_rejected(self):
        """Test that directories are rejected."""
        with tempfile.TemporaryDirectory() as tmpdir:
            fd = validate_file_path(tmpdir)
            assert fd is None
    
    def test_symlink_rejected(self):
        """Test that symbolic links are rejected."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json') as f:
            f.write('{"test": "data"}')
            temp_path = f.name
        
        symlink_path = temp_path + '.link'
        
        try:
            os.symlink(temp_path, symlink_path)
            fd = validate_file_path(symlink_path)
            assert fd is None
        finally:
            if os.path.exists(symlink_path):
                os.unlink(symlink_path)
            os.unlink(temp_path)


class TestScanResult:
    """Test ScanResult class functionality."""
    
    def test_add_finding_updates_counts(self):
        """Test that adding findings updates severity counts."""
        result = ScanResult()
        
        result.add_finding(Finding(Severity.CRITICAL, "Test", "Description"))
        assert result.critical == 1
        
        result.add_finding(Finding(Severity.HIGH, "Test", "Description"))
        assert result.high == 1
        
        result.add_finding(Finding(Severity.MEDIUM, "Test", "Description"))
        assert result.medium == 1
        
        result.add_finding(Finding(Severity.LOW, "Test", "Description"))
        assert result.low == 1
    
    def test_risk_score_calculation(self):
        """Test risk score calculation."""
        result = ScanResult()
        
        result.add_finding(Finding(Severity.CRITICAL, "Test", "Description"))
        result.add_finding(Finding(Severity.HIGH, "Test", "Description"))
        result.add_finding(Finding(Severity.MEDIUM, "Test", "Description"))
        result.add_finding(Finding(Severity.LOW, "Test", "Description"))
        
        result.calculate_risk_score()
        
        expected = (
            1 * Severity.CRITICAL.value +
            1 * Severity.HIGH.value +
            1 * Severity.MEDIUM.value +
            1 * Severity.LOW.value
        )
        assert result.risk_score == expected
    
    def test_risk_score_capped_at_max(self):
        """Test that risk score is capped at maximum."""
        result = ScanResult()
        
        # Add many critical findings
        for _ in range(10):
            result.add_finding(Finding(Severity.CRITICAL, "Test", "Description"))
        
        result.calculate_risk_score()
        assert result.risk_score <= 100


class TestEdgeCases:
    """Test edge cases and error handling."""
    
    def test_unicode_normalization(self):
        """Test that unicode is properly normalized."""
        # This test would require integration with run_scan
        # which needs file descriptors
        pass
    
    def test_large_file_handling(self):
        """Test that large files are rejected."""
        # Create a file larger than MAX_FILE_SIZE_BYTES
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f:
            # Write 51 MB (exceeds 50 MB limit)
            f.write(b'0' * (51 * 1024 * 1024))
            temp_path = f.name
        
        try:
            fd = validate_file_path(temp_path)
            assert fd is None
        finally:
            os.unlink(temp_path)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
