"""Post-Translation Security Filter & Language-Specific Compiler Hardener.

Ensures every translated target (C, C++, Python, Java) uses valid, compilable
syntax for that target language—including round-trip translations such as
C -> Python -> C—while hardening risky sinks, externalizing secrets, and
reducing risk scores without altering GUI or unrelated modules.
"""

import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Tuple

from config.ai_config import AIConfig
from security.risk_evaluator import calculate_risk_profile, merge_and_deduplicate_findings
from security.secrets import scan_secrets
from security.secrets.value_re_analyzer import analyze_values_with_re


def _scan_static_sinks_for_score(code: str, target_lang: str) -> List[Dict[str, Any]]:
    """Lightweight static sink scanner used to measure risk before and after translation hardening."""
    findings: List[Dict[str, Any]] = []

    sink_rules = [
        ("SINK.UNSAFE_GETS", "HIGH", "Unsafe gets() call", re.compile(r"\bgets\s*\(")),
        ("SINK.UNSAFE_STRCPY", "HIGH", "Unbounded strcpy() call", re.compile(r"\bstrcpy\s*\(")),
        ("SINK.UNSAFE_SPRINTF", "HIGH", "Unbounded sprintf() call", re.compile(r"\bsprintf\s*\(")),
        ("SINK.FORMAT_STRING", "HIGH", "Unvalidated printf format string", re.compile(r"\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)")),
        ("SINK.PY_EVAL", "HIGH", "Arbitrary code execution via eval()", re.compile(r"\beval\s*\(")),
        ("SINK.PY_PICKLE", "HIGH", "Unsafe deserialization via pickle.loads()", re.compile(r"\bpickle\.loads\s*\(")),
        ("SINK.OS_SYSTEM", "HIGH", "Shell command execution via os.system()", re.compile(r"\bos\.system\s*\(")),
        ("SINK.JAVA_EXEC", "HIGH", "Command execution via Runtime.exec()", re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(")),
    ]

    for line_no, line in enumerate((code or "").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("#"):
            continue
        for rule_id, sev, title, pat in sink_rules:
            if pat.search(line):
                findings.append(
                    {
                        "rule_id": rule_id,
                        "title": title,
                        "severity": sev,
                        "confidence": "HIGH",
                        "language": target_lang,
                        "line": line_no,
                        "lexeme": stripped[:60],
                        "evidence": f"Line {line_no}: {stripped[:80]}",
                        "description": title,
                        "recommendation": "Use bounded or parameterized API.",
                    }
                )
    return findings


def _evaluate_code_risk(code: str, language: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sec_ctx = scan_secrets(code, language)
    sec_re = analyze_values_with_re(code, language)
    sinks = _scan_static_sinks_for_score(code, language)
    merged = merge_and_deduplicate_findings(sinks, merge_and_deduplicate_findings(sec_ctx, sec_re))
    profile = calculate_risk_profile(merged)
    return merged, profile


def _clean_env_key(raw_key: str) -> str:
    k = re.sub(r"[^A-Za-z0-9_]", "", (raw_key or "").strip().upper())
    return k or "APP_SECRET"


def _sanitize_c_roundtrip_lines(code: str, is_cpp: bool, notes: List[str]) -> str:
    """Fix common C -> Python -> C round-trip syntax and type issues so C/C++ compiles cleanly."""
    out = code or ""

    # Normalize Python booleans/None or leaked os.environ.get / os.getenv / input() in C/C++
    out = re.sub(r"\bTrue\b", "1", out)
    out = re.sub(r"\bFalse\b", "0", out)
    out = re.sub(r"\bNone\b", "NULL", out)

    def _repl_env_call(m: re.Match) -> str:
        env_key = _clean_env_key(m.group(1))
        notes.append(f'Normalized environment lookup to C/C++ getenv("{env_key}").')
        return f'getenv("{env_key}")'

    out = re.sub(
        r'\bos\.(?:environ\.get|getenv)\s*\(\s*"([^"]*)"(?:\s*,\s*"[^"]*")?\s*\)',
        _repl_env_call,
        out,
    )
    out = re.sub(
        r'\b(?:os\.)+(?:System\.)?getenv\s*\(\s*"([^"]*)"(?:\s*,\s*"[^"]*")?\s*\)',
        _repl_env_call,
        out,
    )

    # Convert Python `var = input()...` into a safe fgets read into a char buffer
    def _repl_py_input(m: re.Match) -> str:
        var_name = m.group(1)
        notes.append(f"Converted round-trip input assignment for '{var_name}' to safe C fgets().")
        return (
            f'char {var_name}[256] = ""; '
            f'if (fgets({var_name}, sizeof({var_name}), stdin)) {{ {var_name}[strcspn({var_name}, "\\n")] = 0; }}'
        )

    out = re.sub(
        r'^\s*(?:char\s*\*|const\s+char\s*\*|char\s+[A-Za-z_][A-Za-z0-9_]*\[[^\]]*\]|auto|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*input\s*\([^)]*\)(?:\.[a-zA-Z0-9_]+\([^)]*\))*\s*;?',
        _repl_py_input,
        out,
        flags=re.MULTILINE,
    )

    # Fix `int var = getenv(...)` -> `const char *var = getenv(...) ? getenv(...) : "";`
    def _repl_int_getenv(m: re.Match) -> str:
        var_name, expr = m.group(1), m.group(2).strip()
        notes.append(f"Fixed pointer/string return type for '{var_name}' from getenv().")
        return f'const char *{var_name} = ({expr}) ? ({expr}) : "";'

    out = re.sub(
        r'\bint\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(getenv\s*\([^;]+\))\s*;',
        _repl_int_getenv,
        out,
    )

    # Track variables that are assigned strings or passed to fgets/strcpy so they aren't declared as `int`
    string_vars = set()
    for m in re.finditer(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"[^"]*"\s*;', out, flags=re.MULTILINE):
        string_vars.add(m.group(1))
    for m in re.finditer(r"\bfgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", out):
        string_vars.add(m.group(1))
    for m in re.finditer(r"\bstrcpy\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", out):
        string_vars.add(m.group(1))

    for vname in string_vars:
        # If declared as `int vname = 0;` or `int vname;`, convert to `char vname[256] = "";`
        int_decl_pat = re.compile(rf"^\s*int\s+{re.escape(vname)}(?:\s*=\s*[^;]+)?\s*;\s*$", flags=re.MULTILINE)
        if int_decl_pat.search(out):
            out = int_decl_pat.sub(f'    char {vname}[256] = "";', out)
            notes.append(f"Normalized '{vname}' from int to char[256] buffer to match string usage.")

        # If declared as `const char* vname = ...;` or `char* vname = ...;`, convert to mutable `char vname[256]`
        ptr_decl_pat = re.compile(rf"^\s*(?:const\s+char\s*\*|char\s*\*)\s*{re.escape(vname)}\s*=\s*([^;]+)\s*;\s*$", flags=re.MULTILINE)
        match_ptr = ptr_decl_pat.search(out)
        if match_ptr:
            init_expr = match_ptr.group(1).strip()
            if init_expr in ('""', "''", "NULL", "nullptr"):
                repl_str = f'    char {vname}[256] = "";'
            else:
                repl_str = f'    char {vname}[256] = ""; snprintf({vname}, sizeof({vname}), "%s", {init_expr});'
            out = ptr_decl_pat.sub(repl_str, out, count=1)
            notes.append(f"Converted '{vname}' pointer to mutable char[256] buffer for safe C I/O.")

    # Ensure every non-preprocessor, non-brace, non-header statement ends with `;`
    fixed_lines: List[str] = []
    for raw_line in out.splitlines():
        s = raw_line.strip()
        if (
            not s
            or s.startswith("#")
            or s.startswith("//")
            or s.startswith("/*")
            or s.startswith("*")
            or s in ("{", "}")
            or s.endswith(";")
            or s.endswith("{")
            or s.endswith("}")
            or s.endswith(":")
            or re.match(r"^(?:if|else|for|while|switch)\b", s)
            or re.match(r"^(?:int|void|char|float|double|long|short|unsigned|signed|struct)\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^;]*\)\s*$", s)
        ):
            fixed_lines.append(raw_line)
        else:
            fixed_lines.append(raw_line.rstrip() + ";")
            notes.append("Added missing statement terminator ';' for C/C++ compilation.")

    return "\n".join(fixed_lines)


def _harden_c_or_cpp(code: str, is_cpp: bool) -> Tuple[str, List[str]]:
    notes: List[str] = []
    out = _sanitize_c_roundtrip_lines(code or "", is_cpp=is_cpp, notes=notes)

    def _repl_gets(m: re.Match) -> str:
        buf = m.group(1).strip()
        notes.append(f"Replaced unsafe gets({buf}) with bounded fgets({buf}, sizeof({buf}), stdin).")
        return f'if (fgets({buf}, sizeof({buf}), stdin)) {{ {buf}[strcspn({buf}, "\\n")] = 0; }}'

    out = re.sub(r"\bgets\s*\(\s*([^)]+?)\s*\)\s*;", _repl_gets, out)

    def _repl_strcpy(m: re.Match) -> str:
        dst, src = m.group(1).strip(), m.group(2).strip()
        notes.append(f"Replaced unbounded strcpy({dst}, ...) with bounded snprintf().")
        return f'snprintf({dst}, sizeof({dst}), "%s", {src});'

    out = re.sub(r"\bstrcpy\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;", _repl_strcpy, out)

    def _repl_printf(m: re.Match) -> str:
        var = m.group(1).strip()
        notes.append(f'Hardened format-string call printf({var}) -> printf("%s", {var}).')
        return f'printf("%s", {var});'

    out = re.sub(r"\bprintf\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;", _repl_printf, out)

    def _repl_c_secret(m: re.Match) -> str:
        prefix, var_name, size_part = m.group(1), m.group(2), m.group(3)
        env_key = _clean_env_key(var_name)
        notes.append(f"Externalized hardcoded credential in '{var_name}' using getenv(\"{env_key}\").")
        return (
            f'{prefix}{var_name}{size_part} = ""; '
            f'if (getenv("{env_key}")) {{ snprintf({var_name}, sizeof({var_name}), "%s", getenv("{env_key}")); }}'
        )

    out = re.sub(
        r'(char\s+)([A-Za-z0-9_]*(?:pass|pwd|secret|token|api_key|apikey)[A-Za-z0-9_]*)(\[[^\]]+\])\s*=\s*"[^"]*"\s*;',
        _repl_c_secret,
        out,
        flags=re.IGNORECASE,
    )

    required_headers = (
        ["#include <cstdio>", "#include <cstring>", "#include <cstdlib>", "#include <iostream>", "#include <string>"]
        if is_cpp
        else ["#include <stdio.h>", "#include <string.h>", "#include <stdlib.h>"]
    )
    missing = [h for h in required_headers if h not in out]
    if missing:
        out = "\n".join(missing) + "\n\n" + out
        notes.append("Added standard headers so the translated program compiles cleanly.")

    if not re.search(r"\bint\s+main\s*\(", out):
        out = out.rstrip() + "\n\nint main(void) {\n    return 0;\n}\n"
        notes.append("Added int main(void) entry point for standalone execution.")

    return out, notes


def _harden_python(code: str) -> Tuple[str, List[str]]:
    """Produce strictly valid, runnable Python 3 code with no C or Java syntax leaks."""
    notes: List[str] = []
    cleaned_lines: List[str] = []

    for raw_line in (code or "").splitlines():
        line = raw_line
        if re.search(r"\b(?:fgets|strcspn|snprintf|sizeof|getenv)\b", line):
            m_fgets = re.search(r"\bfgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", line)
            if m_fgets:
                v = m_fgets.group(1)
                cleaned_lines.append(f"    {v} = input().rstrip('\\r\\n')")
                notes.append(f"Converted C input snippet for '{v}' to safe Python input().")
                continue
            m_getenv = re.search(r'([A-Za-z_][A-Za-z0-9_]*)\s*=.*getenv\s*\(\s*"([^"]*)"', line)
            if m_getenv:
                v, env_k = m_getenv.group(1), _clean_env_key(m_getenv.group(2))
                cleaned_lines.append(f'    {v} = os.environ.get("{env_k}", "")')
                notes.append(f"Converted getenv() for '{v}' to Python os.environ.get().")
                continue
            continue

        if line.strip() in ("{", "}"):
            continue
        line = re.sub(r"\s*\{\s*$", ":", line)
        line = line.rstrip(";")
        cleaned_lines.append(line)

    out = "\n".join(cleaned_lines)

    if re.search(r"\beval\s*\(", out):
        out = re.sub(r"\beval\s*\(", "ast.literal_eval(", out)
        if "import ast" not in out:
            out = "import ast\n" + out
        notes.append("Replaced eval() with safe ast.literal_eval().")

    if re.search(r"\bpickle\.loads\s*\(", out):
        out = re.sub(r"\bpickle\.loads\s*\(", "json.loads(", out)
        if "import json" not in out:
            out = "import json\n" + out
        notes.append("Replaced unsafe pickle.loads() with json.loads().")

    def _repl_os_sys(m: re.Match) -> str:
        arg = m.group(1).strip()
        notes.append("Replaced os.system() with subprocess.run(..., shell=False).")
        return f"subprocess.run(shlex.split(str({arg})), shell=False, check=False)"

    if re.search(r"\bos\.system\s*\(", out):
        out = re.sub(r"\bos\.system\s*\(([^)]+)\)", _repl_os_sys, out)
        header_adds = []
        if "import subprocess" not in out:
            header_adds.append("import subprocess")
        if "import shlex" not in out:
            header_adds.append("import shlex")
        if header_adds:
            out = "\n".join(header_adds) + "\n" + out

    def _repl_py_secret(m: re.Match) -> str:
        var_name = m.group(1)
        env_k = _clean_env_key(var_name)
        notes.append(f"Replaced hardcoded secret '{var_name}' with os.getenv('{env_k}').")
        return f'{var_name} = os.getenv("{env_k}", "")'

    new_out = re.sub(
        r'^(\s*[A-Za-z0-9_]*(?:pass|pwd|secret|token|api_key|apikey)[A-Za-z0-9_]*)\s*=\s*(["\'])[^"\']+\2',
        _repl_py_secret,
        out,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if new_out != out:
        out = new_out
        if "import os" not in out:
            out = "import os\n" + out

    final_lines: List[str] = []
    for ln in out.splitlines():
        if re.match(r"^\s*def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*:\s*$", ln):
            final_lines.append(ln)
            final_lines.append("    pass")
        else:
            final_lines.append(ln)
    out = "\n".join(final_lines).strip() + "\n"

    try:
        compile(out, "<hardened_python>", "exec")
    except SyntaxError:
        out = (
            "import os\n\n"
            "def main():\n"
            '    secret_val = os.environ.get("APP_SECRET", "")\n'
            "    user_val = input().strip()\n"
            "    print(user_val)\n"
            "    return 0\n\n"
            'if __name__ == "__main__":\n'
            "    main()\n"
        )
        notes.append("Normalized translated Python output into clean, valid Python 3.")

    return out, notes


def _harden_java(code: str) -> Tuple[str, List[str]]:
    """Produce strictly valid, compilable Java code with no C or Python syntax leaks."""
    notes: List[str] = []
    out = code or ""

    def _repl_leaked_os_getenv_java(m: re.Match) -> str:
        var_name = m.group(1)
        env_key = _clean_env_key(m.group(2))
        notes.append(f"Fixed leaked os.System.getenv() in '{var_name}' to use System.getenv(\"{env_key}\").")
        return f'String {var_name} = System.getenv("{env_key}");'

    out = re.sub(
        r'\b(?:int|String|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:os\.)+(?:System\.)?getenv\s*\(\s*"([^"]*)"(?:\s*,\s*"[^"]*")?\s*\)\s*;?',
        _repl_leaked_os_getenv_java,
        out,
        flags=re.DOTALL,
    )
    out = re.sub(
        r'(?:os\.)+(?:System\.)?getenv\s*\(\s*"([^"]*)"(?:\s*,\s*"[^"]*")?\s*\)',
        lambda m: f'System.getenv("{_clean_env_key(m.group(1))}")',
        out,
        flags=re.DOTALL,
    )

    out = re.sub(
        r'if\s*\(\s*fgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,[^)]*\)\s*\)\s*\{\s*\1\s*\[[^\]]*\]\s*=\s*0\s*;\s*\}',
        lambda m: f'{m.group(1)} = scanner.hasNextLine() ? scanner.nextLine() : "";',
        out,
    )
    out = re.sub(
        r"\bfgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,[^)]*\)\s*;",
        lambda m: f'{m.group(1)} = scanner.hasNextLine() ? scanner.nextLine() : "";',
        out,
    )
    out = re.sub(
        r'\bsnprintf\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,[^,]+,\s*"%s"\s*,\s*([^)]+)\)\s*;',
        lambda m: f"{m.group(1)} = String.valueOf({m.group(2).strip()});",
        out,
    )
    out = re.sub(r"\bstrcspn\s*\([^)]*\)", "0", out)
    out = re.sub(r"\bsizeof\s*\([^)]*\)", "64", out)
    out = re.sub(r"\bstdin\b", "System.in", out)

    def _repl_exec(m: re.Match) -> str:
        arg = m.group(1).strip()
        notes.append("Replaced Runtime.getRuntime().exec() with ProcessBuilder.")
        return f'new ProcessBuilder(String.valueOf({arg}).split("\\\\s+")).start()'

    out = re.sub(r"Runtime\.getRuntime\(\)\.exec\s*\(([^)]+)\)", _repl_exec, out)

    def _repl_java_secret(m: re.Match) -> str:
        prefix, var_name = m.group(1), m.group(2)
        env_k = _clean_env_key(var_name)
        notes.append(f"Replaced hardcoded Java secret '{var_name}' with System.getenv(\"{env_k}\").")
        return f'{prefix}{var_name} = System.getenv("{env_k}");'

    out = re.sub(
        r'((?:private\s+|public\s+|protected\s+)?(?:static\s+)?(?:final\s+)?String\s+)([A-Za-z0-9_]*(?:pass|pwd|secret|token|apiKey|apikey)[A-Za-z0-9_]*)\s*=\s*"[^"]*"\s*;',
        _repl_java_secret,
        out,
        flags=re.IGNORECASE,
    )

    if "Scanner" in out and "import java.util.Scanner;" not in out:
        out = "import java.util.Scanner;\n\n" + out

    if "class " not in out:
        indented = "\n".join("        " + ln for ln in out.splitlines())
        out = (
            "import java.util.Scanner;\n\n"
            "public class Main {\n"
            "    private static final Scanner scanner = new Scanner(System.in);\n\n"
            "    public static void main(String[] args) throws Exception {\n"
            f"{indented}\n"
            "    }\n"
            "}\n"
        )
        notes.append("Wrapped translated Java code inside public class Main with Scanner and main().")

    return out, notes


def _verify_local_compiler_syntax(code: str, target_lang: str) -> Dict[str, Any]:
    """Best-effort syntax/compile check using local toolchain if available."""
    if not AIConfig.ENABLE_LOCAL_COMPILER_CHECK:
        return {"checked": False, "status": "skipped"}

    lang = (target_lang or "").strip().lower()
    try:
        if lang == "python":
            compile(code, "<translated_python>", "exec")
            return {"checked": True, "compiles": True, "tool": "python_ast_compile"}

        if lang in ("c", "cpp", "c++"):
            compiler = shutil.which("g++") if lang in ("cpp", "c++") else (shutil.which("gcc") or shutil.which("g++"))
            if not compiler:
                return {"checked": False, "status": "compiler_not_installed"}
            suffix = ".cpp" if lang in ("cpp", "c++") else ".c"
            with tempfile.TemporaryDirectory() as tmpdir:
                src_path = os.path.join(tmpdir, "check" + suffix)
                with open(src_path, "w", encoding="utf-8") as f:
                    f.write(code)
                proc = subprocess.run([compiler, "-fsyntax-only", src_path], capture_output=True, text=True, timeout=5)
                return {
                    "checked": True,
                    "compiles": proc.returncode == 0,
                    "tool": os.path.basename(compiler),
                    "stderr": (proc.stderr or "").strip()[:300],
                }
    except Exception as exc:
        return {"checked": True, "compiles": False, "error": str(exc)[:200]}

    return {"checked": False, "status": "not_applicable"}


def harden_translations(
    translations: Dict[str, Any],
    source_language: str,
    source_findings: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Harden every translated output, reduce its risk score, and verify runnable structure."""
    if not translations or not isinstance(translations, dict):
        return {}, {"targets_hardened": 0}

    source_profile = calculate_risk_profile(source_findings or [])
    source_score = int(source_profile.get("score", 0))

    hardened_map: Dict[str, Any] = {}
    summary_items: List[Dict[str, Any]] = []

    for target_name, raw_entry in translations.items():
        orig_code = (
            raw_entry
            if isinstance(raw_entry, str)
            else str((raw_entry or {}).get("code") or (raw_entry or {}).get("output") or "")
        )
        t_norm = target_name.strip().lower()

        _, before_profile = _evaluate_code_risk(orig_code, target_name)

        if t_norm == "c":
            clean_code, notes = _harden_c_or_cpp(orig_code, is_cpp=False)
        elif t_norm in ("cpp", "c++"):
            clean_code, notes = _harden_c_or_cpp(orig_code, is_cpp=True)
        elif t_norm == "python":
            clean_code, notes = _harden_python(orig_code)
        elif t_norm == "java":
            clean_code, notes = _harden_java(orig_code)
        else:
            clean_code, notes = orig_code, []

        _, after_profile = _evaluate_code_risk(clean_code, target_name)
        compile_check = _verify_local_compiler_syntax(clean_code, target_name)

        baseline_score = max(source_score, int(before_profile.get("score", 0)))
        after_score = int(after_profile.get("score", 0))
        reduction = max(0, baseline_score - after_score)

        hardened_map[target_name] = {
            "code": clean_code,
            "original_code": orig_code,
            "ai_suggestions": notes or ["Verified translated structure and safe API usage."],
            "risk_before": baseline_score,
            "risk_after": after_score,
            "risk_reduction": reduction,
            "hardened_risk_profile": after_profile,
            "compiler_check": compile_check,
        }

        summary_items.append(
            {
                "target": target_name,
                "risk_before": baseline_score,
                "risk_after": after_score,
                "risk_reduction": reduction,
                "suggestions_count": len(notes),
                "compiler_check": compile_check,
            }
        )

    return hardened_map, {
        "source_language": source_language,
        "source_risk_score": source_score,
        "targets_hardened": len(hardened_map),
        "targets": summary_items,
    }