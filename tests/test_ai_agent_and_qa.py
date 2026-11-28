"""Phase 6 Integration QA & Acceptance Tests (AI Agent, Secrets, Risk Reduction, Multi-Language)."""

import re

from ai_agent.redactor import redact_secrets_in_text
from ai_agent.remediator import generate_remediation_suggestions
from ai_agent.translation_hardener import harden_translations
from security.risk_evaluator import calculate_risk_profile, merge_and_deduplicate_findings
from security.secrets import scan_secrets
from security.secrets.value_re_analyzer import analyze_values_with_re


def test_secret_redaction_masks_credentials_before_ai():
    raw = 'char password[32] = "SuperSecret_2026!"; const char *k = "sk-live-1234567890abcdef999";'
    redacted = redact_secrets_in_text(raw)
    assert "SuperSecret_2026!" not in redacted
    assert "sk-live-1234567890abcdef999" not in redacted
    assert "****" in redacted


def test_ai_agent_suggests_safe_alternatives_for_c_risky_functions():
    c_code = """
int main() {
    char buf[32];
    gets(buf);
    strcpy(buf, "hello");
    printf(buf);
    return 0;
}
"""
    suggestions = generate_remediation_suggestions(c_code, "C", [])
    keywords = [item["risky_keyword"] for item in suggestions["alternatives"]]
    alts = " ".join(item["safe_alternative"] for item in suggestions["alternatives"])
    assert "gets()" in keywords
    assert "strcpy()" in keywords
    assert "fgets" in alts
    assert "snprintf" in alts


def test_translation_hardening_reduces_risk_score_and_adds_headers():
    risky_c = """
int main() {
    char password[32] = "super_secret_123";
    char user_input[100];
    gets(user_input);
    strcpy(user_input, "dangerous");
    return 0;
}
"""
    sec_findings = merge_and_deduplicate_findings(
        scan_secrets(risky_c, "C"),
        analyze_values_with_re(risky_c, "C"),
    )
    translations = {
        "C++": """
int main() {
    char password[32] = "super_secret_123";
    char user_input[100];
    gets(user_input);
    strcpy(user_input, "dangerous");
    return 0;
}
""",
        "Python": """
password = "super_secret_123"
val = eval("2 + 2")
""",
    }

    hardened, summary = harden_translations(translations, "C", sec_findings)
    assert summary["targets_hardened"] == 2

    cpp_entry = hardened["C++"]
    assert re.search(r"\bgets\s*\(", cpp_entry["code"]) is None
    assert "fgets(" in cpp_entry["code"]
    assert "super_secret_123" not in cpp_entry["code"]
    assert "#include <cstdio>" in cpp_entry["code"]
    assert cpp_entry["risk_after"] < cpp_entry["risk_before"]
    assert "verified" in cpp_entry
    assert cpp_entry["verified"] == (
        cpp_entry["compiler_check"].get("checked") is True
        and cpp_entry["compiler_check"].get("compiles") is True
    )

    py_entry = hardened["Python"]
    assert "ast.literal_eval(" in py_entry["code"]
    assert "super_secret_123" not in py_entry["code"]
    assert py_entry["risk_after"] <= py_entry["risk_before"]
    assert py_entry["verified"] is True


def test_translation_check_rejects_empty_output_and_reports_compile_failure(monkeypatch):
    from ai_agent import translation_hardener

    empty_check = translation_hardener._verify_local_compiler_syntax("  \n", "python")
    assert empty_check["checked"] is True
    assert empty_check["compiles"] is False

    monkeypatch.setattr(
        translation_hardener,
        "_verify_local_compiler_syntax",
        lambda code, language: {"checked": True, "compiles": False, "error": "test failure"},
    )
    results, _ = harden_translations({"Python": "print('ok')"}, "C", [])
    assert results["Python"]["verified"] is False
    assert any("has not been verified" in note for note in results["Python"]["ai_suggestions"])


def test_c_translation_of_environment_secret_avoids_unsupported_ternary():
    source = '''
int main() {
    String password = os.getenv("PASSWORD", "");
    return 0;
}
'''

    translated, _ = harden_translations({"C": source}, "Python", [])[0:2]
    c_code = translated["C"]["code"]

    assert 'const char *password = getenv("PASSWORD");' in c_code
    assert "?" not in c_code


def test_value_re_detects_renamed_secret_identifier():
    code = 'completely_renamed_var = "P@ssw0rd_Secret_2026!"'
    findings = analyze_values_with_re(code, "Python")
    assert len(findings) == 1
    assert calculate_risk_profile(findings)["score"] > 0
