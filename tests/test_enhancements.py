"""Tests for the detailed-analysis, secure-fix, scoring, recommendation and compare features."""
import re

import pytest

from app import app, collect_findings
from security.risk_evaluator import calculate_risk_profile
from security.vulnerability_insights import (
    build_security_recommendations,
    compare_analyses,
    enrich_findings,
)

PY_VULN = '''import os
import pickle

api_key = "sk_live_1234567890abcdef"

def run(user_val):
    sql = "SELECT * FROM users WHERE id = " + user_val
    os.system("echo " + user_val)
    data = pickle.loads(user_val)
'''

PY_FIXED = '''import os
import json
import subprocess

api_key = os.environ.get("API_KEY")

def run(user_val):
    sql = "SELECT * FROM users WHERE id = ?"
    cursor.execute(sql, (user_val,))
    subprocess.run(["echo", user_val], shell=False, check=True)
    data = json.loads(user_val)
'''


def _f(rule, sev):
    return {"rule_id": rule, "severity": sev, "line": 1, "lexeme": "x"}


# ---------------- 1. Detailed vulnerability analysis ----------------

def test_findings_get_beginner_details_and_cwe():
    _, findings = collect_findings(PY_VULN, "python")
    by_rule = {f["rule_id"]: f for f in findings}
    sql = by_rule["PY-006"]
    assert sql["vuln_name"] == "SQL Injection"
    assert sql["cwe"] == "CWE-89"
    assert sql["cwe_url"].endswith("/89.html")
    assert sql["line"] == 7
    assert sql["why"] and sql["impact"] and sql["solution"]
    assert sql["severity"] == "HIGH"
    # original engine fields are preserved
    for key in ("title", "description", "recommendation", "evidence", "lexeme"):
        assert key in sql
    assert by_rule["PY-003"]["cwe"] == "CWE-78"
    assert by_rule["PY-004"]["cwe"] == "CWE-502"


# ---------------- 2. Secure code suggestions ----------------

def test_secure_fix_is_built_from_the_real_line_and_not_applied():
    _, findings = collect_findings(PY_VULN, "python")
    by_rule = {f["rule_id"]: f for f in findings}
    sql_fix = by_rule["PY-006"]["secure_fix"]
    assert sql_fix["original_code"].strip() == 'sql = "SELECT * FROM users WHERE id = " + user_val'
    assert '"SELECT * FROM users WHERE id = ?"' in sql_fix["suggested_code"]
    assert "(user_val,)" in sql_fix["suggested_code"]
    assert sql_fix["applied"] is False
    cmd_fix = by_rule["PY-003"]["secure_fix"]["suggested_code"]
    assert "subprocess.run(['echo', user_val], shell=False" in cmd_fix


def test_secret_value_is_masked_in_secure_fix():
    _, findings = collect_findings(PY_VULN, "python")
    secret = next(f for f in findings if f["line"] == 4)
    fix = secret["secure_fix"]
    assert "1234567890abcdef" not in fix["original_code"]
    assert "1234567890abcdef" not in fix["suggested_code"]
    assert 'os.environ.get("API_KEY")' in fix["suggested_code"]


@pytest.mark.parametrize("rule,lexeme,line,expected", [
    ("SEC-001", "gets()", "    gets(buf);", "fgets(buf, sizeof(buf), stdin)"),
    ("SEC-002", "printf(msg)", "    printf(msg);", 'printf("%s", msg);'),
    ("SEC-006", "strcpy()", "    strcpy(dst, src);", 'snprintf(dst, sizeof(dst), "%s", src);'),
    ("CPP-001", "new", "    int* p = new int[50];", "std::make_unique<int[]>(50)"),
])
def test_c_cpp_secure_fixes(rule, lexeme, line, expected):
    finding = {"rule_id": rule, "line": 1, "lexeme": lexeme, "severity": "HIGH"}
    fix = enrich_findings([finding], line, "cpp")[0]["secure_fix"]
    assert expected in fix["suggested_code"]


def test_uninitialized_variable_fix_points_at_declaration():
    code = "int main() {\n    int total;\n    int x = total + 1;\n}"
    finding = {"rule_id": "SEC-005", "line": 3, "lexeme": "total", "severity": "MEDIUM"}
    fix = enrich_findings([finding], code, "c")[0]["secure_fix"]
    assert fix["line"] == 2
    assert fix["suggested_code"].strip() == "int total = 0;"


def test_java_sql_fix_uses_prepared_statement():
    _, findings = collect_findings(open("samples/java_vulnerable.java").read(), "java")
    sql = next(f for f in findings if f["rule_id"] == "JAVA-003")
    assert "prepareStatement" in sql["secure_fix"]["suggested_code"]
    assert "ps.setString(1, cmd);" in sql["secure_fix"]["suggested_code"]


# ---------------- 3. Risk scoring ----------------

@pytest.mark.parametrize("findings,score,level", [
    ([], 0, "CLEAN"),
    ([_f("A", "LOW")], 5, "LOW"),
    ([_f("A", "MEDIUM")], 20, "MEDIUM"),          # floor for a medium issue
    ([_f("A", "HIGH")], 45, "HIGH"),               # one high issue is never "low risk"
    ([_f("A", "HIGH")] * 2, 50, "HIGH"),
    ([_f("A", "CRITICAL")], 75, "CRITICAL"),
    ([_f("A", "LOW")] * 20, 44, "MEDIUM"),         # many low issues capped below High
    ([_f("A", "HIGH")] * 5, 100, "CRITICAL"),
])
def test_risk_score_is_consistent_with_category(findings, score, level):
    rp = calculate_risk_profile(findings)
    assert rp["score"] == score
    assert rp["level"] == level
    assert rp["explanation"]


def test_risk_score_is_deterministic_and_explained():
    _, findings = collect_findings(PY_VULN, "python")
    a, b = calculate_risk_profile(findings), calculate_risk_profile(list(reversed(findings)))
    assert a["score"] == b["score"] and a["level"] == b["level"]
    assert any("points" in line for line in a["explanation"])
    assert sum(item["points"] for item in a["breakdown"]) == a["raw_points"]


# ---------------- 4. Security recommendations ----------------

def test_recommendations_only_match_detected_problems():
    _, findings = collect_findings(PY_VULN, "python")
    recs = build_security_recommendations(findings, PY_VULN, "python")
    cats = {r["category"] for r in recs}
    assert {"safe_queries", "command_execution", "secrets", "deserialization", "input_validation"} <= cats
    assert "randomness" not in cats and "memory_safety" not in cats
    for r in recs:
        assert r["based_on"], r["category"]   # every recommendation points at real lines


def test_clean_code_has_no_recommendations():
    code = "def add(a, b):\n    return a + b\n"
    _, findings = collect_findings(code, "python")
    assert build_security_recommendations(findings, code, "python") == []


def test_password_signals_trigger_password_and_auth_recommendations():
    code = 'import hashlib\ndef check(password, stored):\n    h = hashlib.md5(password.encode()).hexdigest()\n    return h == stored_password\n'
    recs = build_security_recommendations([], code, "python")
    cats = {r["category"] for r in recs}
    assert "password_protection" in cats and "authentication" in cats


# ---------------- 5. Before vs after ----------------

def test_compare_reports_resolved_remaining_and_new():
    _, before = collect_findings(PY_VULN, "python")
    fixed_with_new_bug = PY_FIXED + "    eval(user_val)\n"
    _, after = collect_findings(fixed_with_new_bug, "python")
    cmp = compare_analyses(before, after)
    resolved = {x["rule_id"] for x in cmp["resolved"]}
    assert {"PY-006", "PY-003", "PY-004"} <= resolved
    assert [x["rule_id"] for x in cmp["new"]] == ["PY-002"]
    assert cmp["counts"]["previous"] == len(before)
    assert cmp["risk_after"]["score"] < cmp["risk_before"]["score"]
    assert "new issue" in cmp["verdict"]


def test_compare_matches_findings_when_lines_move():
    code = 'x = 1\neval(a)\n'
    moved = '\n\n\nx = 1\neval(a)\n'
    _, b = collect_findings(code, "python")
    _, a = collect_findings(moved, "python")
    cmp = compare_analyses(b, a)
    assert cmp["counts"]["remaining"] == 1 and not cmp["new"] and not cmp["resolved"]
    assert cmp["remaining"][0]["line_before"] == 2 and cmp["remaining"][0]["line"] == 5


def _logged_in_client():
    app.config["TESTING"] = True
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["_csrf_token"] = "t"
    return client


def test_compare_endpoint_requires_csrf():
    app.config["TESTING"] = True
    r = app.test_client().post("/compare", json={"language": "python", "original_code": "x=1", "corrected_code": "x=2"})
    assert r.status_code == 400


def test_compare_endpoint_requires_login():
    client = _logged_in_client()
    r = client.post("/compare", headers={"X-CSRF-Token": "t"},
                    json={"language": "python", "original_code": "x=1", "corrected_code": "x=2"})
    assert r.status_code in (302, 401)
