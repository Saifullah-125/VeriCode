# Multi-Language Secure Compiler & Static Vulnerability Analyzer
Supporting **C, C++, Python, and Java** with upfront language selection, compiler phase inspection, exact lexeme extraction, line tracking, threat scoring, and PDF report export.

## Key Capabilities
- **Upfront Language Selection**: The application explicitly prompts the user to select the target language (C, C++, Python, or Java) before accepting and compiling the source code.
- **Accurate Weak Part & Lexeme Identification**: Pinpoints the exact line number, vulnerable code lexeme (e.g., `gets()`, `eval()`, `Runtime.getRuntime().exec()`), raw evidence, and recommended mitigation.
- **Compiler Front-End Pipelines**:
  - **C & C++**: Custom PLY (Lex/Yacc) lexer and parser generating tokens, symbol table, and AST.
  - **Python**: Native Python `ast` and `tokenize` engine analyzing bytecode and syntax trees.
  - **Java**: Java AST tokenizer and semantic pattern recognizer.
- **Overall Program Risk Strength Meter**: 0 to 100 aggregated threat scoring with visual risk gauge (Clean, Low, Moderate, High, Critical).
- **Dual Interface Modes**:
  1. **Web Dashboard**: Interactive two-step wizard with visual language cards, sample loaders, compiler tabs, and ReportLab PDF export.
  2. **Interactive CLI (`cli_analyzer.py`)**: Terminal workflow that interactively asks for language, input mode, and prints exact weak parts.
- **Authentication**: SQLite-backed user registration and login session management.
- **Web protections**: CSRF tokens on browser form/API writes, in-memory login
  throttling (five failed attempts per IP per 15 minutes), and stronger password
  rules (12+ characters with upper/lowercase, number, and special character).

The built-in login throttling is process-local. A multi-worker or public
deployment should use a shared rate-limit store and enable HTTPS cookie security
with `COOKIE_SECURE=1`.

### AI-assisted code translation

When `GEMINI_API_KEY` is available in the environment, the translator asks the
configured Gemini model for complete source files and checks generated syntax
with a local compiler when one is installed. A failed local check triggers one
AI repair attempt; if that still fails, VeriCode falls back to its local
transcompiler. Without an API key, the local transcompiler is used directly.
Source code is sent to Gemini only when this API key is configured; detected
secrets are redacted before the request. C/C++ verification requires `gcc` or
`g++`, Java verification requires `javac`, and Python is checked by Python's
parser.

## Quick Start

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Run automated tests:
   ```bash
   python -m pytest -q
   ```

   This runs the complete test suite, including compiler pipelines, workspace
   validation, secret scanning, translation hardening, and AI-agent behavior.
   Translation outputs are marked `verified` only when a local syntax/compiler
   check succeeds. C/C++, Java, and Python compiler checks require the relevant
   local toolchain; without it, the result remains unverified.

3. Launch Web Application:
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your web browser.

4. Or Run Terminal Interactive Analyzer:
   ```bash
   python cli_analyzer.py
   ```
