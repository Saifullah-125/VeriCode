from ai_agent.code_translator import translate_code
from compiler.transcompiler import transcompile
from config.ai_config import AIConfig


def test_c_python_c_roundtrip_keeps_mutable_input_buffer_valid():
    source = """
int main() {
    char user_input[100];
    gets(user_input);
    printf(user_input);
    strcpy(user_input, "done");
    return 0;
}
"""

    python_code = transcompile(source, "c", "python")
    compile(python_code, "<translated_python>", "exec")
    c_code = transcompile(python_code, "python", "c")

    assert "char user_input[128] = \"\";" in c_code
    assert "fgets(user_input, sizeof(user_input), stdin);" in c_code
    assert 'snprintf(user_input, sizeof(user_input), "%s", "done");' in c_code
    assert "const char* user_input" not in c_code


def test_ai_translation_uses_local_fallback_when_disabled(monkeypatch):
    monkeypatch.setattr(AIConfig, "ENABLE_EXTERNAL_LLM", False)
    fallback_calls = []

    result = translate_code(
        "print('hello')",
        "python",
        "c",
        fallback=lambda: fallback_calls.append(True) or "local C output",
    )

    assert result == "local C output"
    assert fallback_calls == [True]


def test_ai_translation_retries_compile_error_then_falls_back(monkeypatch):
    from ai_agent import code_translator, translation_hardener

    monkeypatch.setattr(AIConfig, "ENABLE_EXTERNAL_LLM", True)
    monkeypatch.setattr(AIConfig, "GEMINI_API_KEY", "test-key")
    responses = iter(["first attempt", "repaired attempt"])
    monkeypatch.setattr(code_translator, "_call_gemini", lambda prompt: next(responses))
    monkeypatch.setattr(
        translation_hardener,
        "_verify_local_compiler_syntax",
        lambda code, language: {
            "checked": True,
            "compiles": False,
            "stderr": "test compile error",
        },
    )

    result = translate_code(
        "int main() { return 0; }",
        "c",
        "python",
        fallback=lambda: "local fallback",
    )

    assert result == "local fallback"
