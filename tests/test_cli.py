"""
Tests for secure-automation-audit cli.py

Coverage areas:
  - Finding / ScanResult data classes
  - scan_secrets()      — secret pattern detection
  - scan_http_urls()    — insecure HTTP detection
  - scan_sql_injection()— SQL injection pattern detection
  - scan_missing_auth() — missing authentication detection
  - validate_file_path()— path traversal prevention
  - run_scan()          — end-to-end orchestration & risk scoring
  - progress_bar()      — edge cases (zero total, completion)
"""

import os
import sys
import json
import tempfile
import pytest

# Make cli importable from the project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cli
from cli import (
    Finding,
    ScanResult,
    scan_secrets,
    scan_http_urls,
    scan_sql_injection,
    scan_missing_auth,
    validate_file_path,
    run_scan,
    progress_bar,
    SEVERITY_WEIGHTS,
    MAX_RISK_SCORE,
)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _write_temp(content: str, suffix: str = ".json") -> str:
    """Write *content* to a temp file inside the cwd (an allowed scan dir)."""
    cwd = os.path.abspath(".")
    fd, path = tempfile.mkstemp(suffix=suffix, dir=cwd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


# ─────────────────────────────────────────────────────────────────────────────
# Finding & ScanResult
# ─────────────────────────────────────────────────────────────────────────────

class TestFinding:
    def test_required_fields_stored(self):
        f = Finding("CRITICAL", "Bad Key", "Found a secret", "file.py:10", "CWE-798", "Use env vars")
        assert f.severity == "CRITICAL"
        assert f.title == "Bad Key"
        assert f.description == "Found a secret"
        assert f.location == "file.py:10"
        assert f.cwe == "CWE-798"
        assert f.fix == "Use env vars"

    def test_optional_fields_default_to_empty(self):
        f = Finding("HIGH", "Missing Auth", "No auth found")
        assert f.location == ""
        assert f.cwe == ""
        assert f.fix == ""


class TestScanResult:
    def test_initial_state_is_zero(self):
        r = ScanResult()
        assert r.findings == []
        assert r.risk_score == 0
        assert r.critical == 0
        assert r.high == 0
        assert r.medium == 0
        assert r.low == 0


# ─────────────────────────────────────────────────────────────────────────────
# scan_secrets
# ─────────────────────────────────────────────────────────────────────────────

class TestScanSecrets:
    def test_detects_aws_access_key(self):
        content = 'key = "AKIAIOSFODNN7EXAMPLE"'
        findings = scan_secrets(content, "test.json")
        titles = [f.title for f in findings]
        assert any("AWS Access Key" in t for t in titles)

    def test_detects_stripe_live_key(self):
        content = 'api_key = "sk_live_abcdefghijklmnopqrstuvwx"'
        findings = scan_secrets(content, "test.json")
        assert any("Stripe" in f.title for f in findings)

    def test_detects_stripe_test_key(self):
        content = 'api_key = "sk_test_abcdefghijklmnopqrstuvwx"'
        findings = scan_secrets(content, "test.json")
        assert any("Stripe" in f.title for f in findings)

    def test_detects_github_token(self):
        content = 'token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"'
        findings = scan_secrets(content, "test.json")
        assert any("GitHub" in f.title for f in findings)

    def test_detects_openai_key(self):
        content = 'key = "sk-' + "A" * 48 + '"'
        findings = scan_secrets(content, "test.json")
        assert any("OpenAI" in f.title for f in findings)

    def test_detects_slack_token(self):
        content = 'token = "xoxb-12345678901-12345678901-abcdefghijklmnop"'
        findings = scan_secrets(content, "test.json")
        assert any("Slack" in f.title for f in findings)

    def test_detects_google_api_key(self):
        content = 'key = "AIzaSyDdI0hATiAezeXZ6IIReaHB6J8GgrjC9XY"'
        findings = scan_secrets(content, "test.json")
        assert any("Google" in f.title for f in findings)

    def test_detects_jwt_token(self):
        content = 'token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123def456"'
        findings = scan_secrets(content, "test.json")
        assert any("JWT" in f.title for f in findings)

    def test_detects_database_url(self):
        content = 'db = "postgres://user:pass@db.example.com/prod"'
        findings = scan_secrets(content, "test.json")
        assert any("Database" in f.title for f in findings)

    def test_detects_private_key_header(self):
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        findings = scan_secrets(content, "test.json")
        assert any("Private Key" in f.title for f in findings)

    def test_reports_correct_line_number(self):
        content = "line1\nline2\nAKIAIOSFODNN7EXAMPLE\nline4"
        findings = scan_secrets(content, "workflow.json")
        aws_findings = [f for f in findings if "AWS Access Key" in f.title]
        assert aws_findings, "Expected at least one AWS Access Key finding"
        assert "workflow.json:3" in aws_findings[0].location

    def test_clean_content_returns_no_findings(self):
        content = '{"name": "My Workflow", "steps": [{"action": "log", "message": "hello"}]}'
        findings = scan_secrets(content, "clean.json")
        assert findings == []

    def test_all_findings_are_critical_severity(self):
        content = 'key = "AKIAIOSFODNN7EXAMPLE"'
        findings = scan_secrets(content, "test.json")
        for f in findings:
            assert f.severity == "CRITICAL"

    def test_all_findings_reference_cwe_798(self):
        content = 'key = "AKIAIOSFODNN7EXAMPLE"'
        findings = scan_secrets(content, "test.json")
        for f in findings:
            assert f.cwe == "CWE-798"

    def test_multiple_secrets_detected_independently(self):
        content = (
            'aws_key = "AKIAIOSFODNN7EXAMPLE"\n'
            'stripe = "sk_live_abcdefghijklmnopqrstuvwx"\n'
        )
        findings = scan_secrets(content, "test.json")
        assert len(findings) >= 2

    def test_detects_generic_api_key(self):
        content = 'api_key = "supersecretapikey1234567"'
        findings = scan_secrets(content, "test.json")
        assert any("API Key" in f.title or "api_key" in f.title.lower() for f in findings)

    def test_detects_generic_password(self):
        content = 'password = "mysuperpassword"'
        findings = scan_secrets(content, "test.json")
        assert any("Password" in f.title for f in findings)


# ─────────────────────────────────────────────────────────────────────────────
# scan_http_urls
# ─────────────────────────────────────────────────────────────────────────────

class TestScanHttpUrls:
    def test_detects_plain_http_url(self):
        content = 'url = "http://api.thirdparty.com/v1/data"'
        findings = scan_http_urls(content, "test.json")
        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert findings[0].cwe == "CWE-319"

    def test_https_url_not_flagged(self):
        content = 'url = "https://api.thirdparty.com/v1/data"'
        findings = scan_http_urls(content, "test.json")
        assert findings == []

    def test_localhost_not_flagged(self):
        content = 'url = "http://localhost:3000/health"'
        findings = scan_http_urls(content, "test.json")
        assert findings == []

    def test_127_0_0_1_not_flagged(self):
        content = 'url = "http://127.0.0.1:8080/api"'
        findings = scan_http_urls(content, "test.json")
        assert findings == []

    def test_example_com_not_flagged(self):
        content = 'url = "http://example.com/test"'
        findings = scan_http_urls(content, "test.json")
        assert findings == []

    def test_dot_local_not_flagged(self):
        content = 'url = "http://mydevbox.local/api"'
        findings = scan_http_urls(content, "test.json")
        assert findings == []

    def test_reports_correct_filename_and_line(self):
        content = "step1\nstep2\nurl = http://insecure.example.org/data\nstep4"
        findings = scan_http_urls(content, "workflow.json")
        assert findings
        assert "workflow.json:3" in findings[0].location

    def test_multiple_http_urls_all_detected(self):
        content = (
            'a = "http://bad1.com/x"\n'
            'b = "http://bad2.com/y"\n'
        )
        findings = scan_http_urls(content, "test.json")
        assert len(findings) == 2

    def test_fix_suggests_https(self):
        content = 'url = "http://api.external.com/data"'
        findings = scan_http_urls(content, "test.json")
        assert "HTTPS" in findings[0].fix or "https" in findings[0].fix.lower()

    def test_no_findings_on_clean_content(self):
        content = '{"config": {"endpoint": "https://secure.example.com/api"}}'
        findings = scan_http_urls(content, "clean.json")
        assert findings == []


# ─────────────────────────────────────────────────────────────────────────────
# scan_sql_injection
# ─────────────────────────────────────────────────────────────────────────────

class TestScanSqlInjection:
    def test_detects_string_concat_select(self):
        # Pattern requires the concatenation to be followed by a quote char,
        # e.g.  ... + "'" + user_input  (not  ... + variable  alone).
        content = "query = \"SELECT * FROM users WHERE name='\" + \"'\" + user_input"
        findings = scan_sql_injection(content, "test.py")
        assert findings

    def test_detects_template_literal_injection(self):
        content = r'query = "DELETE FROM sessions WHERE token=${token}"'
        findings = scan_sql_injection(content, "test.js")
        assert findings

    def test_detects_fstring_sql(self):
        content = "query = f'SELECT * FROM orders WHERE id={order_id}'"
        findings = scan_sql_injection(content, "test.py")
        assert findings

    def test_detects_insert_with_concat(self):
        content = "sql = \"INSERT INTO logs VALUES ('\" + msg + \"')\" "
        findings = scan_sql_injection(content, "test.py")
        assert findings

    def test_no_findings_for_parameterized_query(self):
        content = 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
        findings = scan_sql_injection(content, "test.py")
        assert findings == []

    def test_all_findings_are_critical(self):
        content = 'q = "SELECT * FROM t WHERE x=" + v'
        findings = scan_sql_injection(content, "test.py")
        for f in findings:
            assert f.severity == "CRITICAL"

    def test_finding_references_cwe_89(self):
        content = "q = \"SELECT * FROM t WHERE x='\" + \"'\" + v"
        findings = scan_sql_injection(content, "test.py")
        assert any(f.cwe == "CWE-89" for f in findings)

    def test_duplicate_pattern_on_same_line_counted_once(self):
        # A line matching multiple patterns should still produce one finding
        content = r'q = "SELECT id FROM t WHERE x=${x} AND y=${y}"'
        findings = scan_sql_injection(content, "test.py")
        assert len(findings) == 1


# ─────────────────────────────────────────────────────────────────────────────
# scan_missing_auth
# ─────────────────────────────────────────────────────────────────────────────

class TestScanMissingAuth:
    def test_api_without_auth_flagged(self):
        content = '{"endpoint": "https://api.example.com/data", "method": "GET"}'
        findings = scan_missing_auth(content, "test.json")
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert findings[0].cwe == "CWE-306"

    def test_api_with_token_not_flagged(self):
        content = '{"endpoint": "https://api.example.com/data", "token": "Bearer xyz"}'
        findings = scan_missing_auth(content, "test.json")
        assert findings == []

    def test_api_with_auth_keyword_not_flagged(self):
        content = '{"endpoint": "/api/users", "auth": {"type": "oauth2"}}'
        findings = scan_missing_auth(content, "test.json")
        assert findings == []

    def test_api_with_bearer_not_flagged(self):
        content = 'Authorization: Bearer mytoken\nendpoint: /api/v1'
        findings = scan_missing_auth(content, "test.yaml")
        assert findings == []

    def test_api_with_apikey_field_not_flagged(self):
        content = '{"api": "v1", "apikey": "abc123"}'
        findings = scan_missing_auth(content, "test.json")
        assert findings == []

    def test_api_with_api_key_field_not_flagged(self):
        content = '{"api": "v1", "api_key": "abc123"}'
        findings = scan_missing_auth(content, "test.json")
        assert findings == []

    def test_non_api_content_not_flagged(self):
        content = '{"name": "My Workflow", "description": "Sends an email"}'
        findings = scan_missing_auth(content, "test.json")
        assert findings == []

    def test_endpoint_keyword_triggers_check(self):
        content = '{"endpoint": "https://myservice.com/users"}'
        findings = scan_missing_auth(content, "test.json")
        assert len(findings) == 1

    def test_finding_fix_mentions_authentication(self):
        content = '{"api": "v1", "url": "https://service.com"}'
        findings = scan_missing_auth(content, "test.json")
        assert findings
        assert "auth" in findings[0].fix.lower() or "authentication" in findings[0].fix.lower()


# ─────────────────────────────────────────────────────────────────────────────
# validate_file_path
# ─────────────────────────────────────────────────────────────────────────────

class TestValidateFilePath:
    def test_valid_file_in_cwd_accepted(self, tmp_path, monkeypatch):
        # Point cwd to tmp_path and update ALLOWED_SCAN_DIRS accordingly
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "workflow.json"
        target.write_text('{"ok": true}')
        result = validate_file_path(str(target))
        assert result is not None
        assert os.path.isabs(result)

    def test_empty_string_returns_none(self):
        assert validate_file_path("") is None

    def test_none_like_empty_string_returns_none(self):
        assert validate_file_path("") is None

    def test_nonexistent_file_returns_none(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        result = validate_file_path(str(tmp_path / "does_not_exist.json"))
        assert result is None

    def test_directory_path_returns_none(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        result = validate_file_path(str(tmp_path))
        assert result is None

    def test_path_traversal_outside_allowed_dir_rejected(self, tmp_path, monkeypatch):
        # Allowed dir is a subdirectory; attempt to escape via ..
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        outside = tmp_path / "secret.txt"
        outside.write_text("secret data")
        monkeypatch.chdir(allowed)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(allowed)])
        traversal_path = str(allowed / ".." / "secret.txt")
        result = validate_file_path(traversal_path)
        assert result is None

    def test_returns_absolute_canonical_path(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "myfile.json"
        target.write_text("{}")
        result = validate_file_path(str(target))
        assert result == os.path.realpath(str(target))


# ─────────────────────────────────────────────────────────────────────────────
# run_scan — integration / orchestration
# ─────────────────────────────────────────────────────────────────────────────

class TestRunScan:
    def test_returns_none_for_invalid_path(self, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        result = run_scan("/nonexistent/path/file.json")
        assert result is None

    def test_returns_scan_result_for_valid_file(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "clean.json"
        target.write_text('{"name": "workflow"}')
        result = run_scan(str(target))
        assert result is not None
        assert isinstance(result, ScanResult)

    def test_findings_populated_for_vulnerable_file(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        content = json.dumps({
            "api_key": "AKIAIOSFODNN7EXAMPLE",
            "endpoint": "http://api.external.com/data",
        })
        target = tmp_path / "vuln.json"
        target.write_text(content)
        result = run_scan(str(target))
        assert result is not None
        assert len(result.findings) > 0

    def test_critical_count_matches_findings(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        # One AWS key → at least one CRITICAL
        target = tmp_path / "crit.json"
        target.write_text('{"key": "AKIAIOSFODNN7EXAMPLE"}')
        result = run_scan(str(target))
        assert result is not None
        assert result.critical == sum(1 for f in result.findings if f.severity == "CRITICAL")

    def test_risk_score_capped_at_100(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        # Pack many critical findings to overflow the cap
        secrets = "\n".join(f'key{i} = "AKIA{"X"*16}"' for i in range(20))
        target = tmp_path / "many.json"
        target.write_text(secrets)
        result = run_scan(str(target))
        assert result is not None
        assert result.risk_score <= MAX_RISK_SCORE

    def test_risk_score_zero_for_clean_file(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "clean.json"
        target.write_text('{"name": "safe workflow"}')
        result = run_scan(str(target))
        assert result is not None
        assert result.risk_score == 0

    def test_risk_score_formula(self, tmp_path, monkeypatch):
        """Risk score = min(100, critical*25 + high*15 + medium*5 + low*1)."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        # 1 HIGH finding expected: api endpoint without auth
        target = tmp_path / "auth.json"
        target.write_text('{"endpoint": "https://api.example.com/data"}')
        result = run_scan(str(target))
        assert result is not None
        expected = min(
            MAX_RISK_SCORE,
            result.critical * SEVERITY_WEIGHTS["CRITICAL"] +
            result.high * SEVERITY_WEIGHTS["HIGH"] +
            result.medium * SEVERITY_WEIGHTS["MEDIUM"] +
            result.low * SEVERITY_WEIGHTS["LOW"],
        )
        assert result.risk_score == expected

    def test_verbose_mode_does_not_alter_findings(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "file.json"
        target.write_text('{"key": "AKIAIOSFODNN7EXAMPLE"}')
        result_normal = run_scan(str(target), verbose=False)
        result_verbose = run_scan(str(target), verbose=True)
        assert result_normal is not None
        assert result_verbose is not None
        assert len(result_normal.findings) == len(result_verbose.findings)
        assert result_normal.risk_score == result_verbose.risk_score

    def test_high_count_matches_findings(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(cli, "ALLOWED_SCAN_DIRS", [str(tmp_path)])
        target = tmp_path / "high.json"
        # API without auth → HIGH finding
        target.write_text('{"endpoint": "https://api.example.com/v1"}')
        result = run_scan(str(target))
        assert result is not None
        assert result.high == sum(1 for f in result.findings if f.severity == "HIGH")


# ─────────────────────────────────────────────────────────────────────────────
# progress_bar — edge cases
# ─────────────────────────────────────────────────────────────────────────────

class TestProgressBar:
    def test_zero_total_returns_early(self, capsys):
        progress_bar(0, 0)
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_negative_total_returns_early(self, capsys):
        progress_bar(5, -1)
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_completion_prints_newline(self, capsys):
        progress_bar(10, 10)
        captured = capsys.readouterr()
        assert "\n" in captured.out

    def test_partial_progress_does_not_print_newline(self, capsys):
        progress_bar(5, 10)
        captured = capsys.readouterr()
        # The output goes to stdout via sys.stdout.write, not print;
        # partial should NOT end with a standalone newline
        assert "\n" not in captured.out
