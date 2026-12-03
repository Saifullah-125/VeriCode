import io
import os
import hmac
import secrets
import time
import threading
from collections import defaultdict, deque
from xml.sax.saxutils import escape as _x
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash, session, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from compiler.c_cpp_lexer import build_c_lexer
from compiler.c_cpp_parser import c_parser
from compiler.semantic import SemanticAnalyzer
from compiler.transcompiler import get_all_conversions, transcompile
from security.c_cpp_engine import CCppSecurityEngine
from security.python_engine import analyze_python_code
from security.java_engine import analyze_java_code
from security.risk_evaluator import calculate_risk_profile
from auth import init_db, User, validate_password

from security.secrets.value_re_analyzer import analyze_values_with_re
from security.risk_evaluator import merge_and_deduplicate_findings, calculate_risk_profile
from security.vulnerability_insights import (
    enrich_findings,
    build_security_recommendations,
    compare_analyses,
)

from ai_agent import generate_remediation_suggestions, harden_translations

app = Flask(__name__)

_env_secret = os.environ.get("FLASK_SECRET_KEY")
if _env_secret:
    app.secret_key = _env_secret.encode("utf-8")
else:
    _kf = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.secret_key')
    if not os.path.exists(_kf):
        with open(_kf, 'wb') as _f:
            _f.write(os.urandom(24))
    with open(_kf, 'rb') as _f:
        app.secret_key = _f.read()

app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('COOKIE_SECURE', '0').strip().lower() in {'1', 'true', 'yes', 'on'}

SUPPORTED_LANGUAGES = {
    "c": "c",
    "cpp": "cpp",
    "c++": "cpp",
    "python": "python",
    "py": "python",
    "java": "java",
}

init_db()
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'error'

_login_attempts = defaultdict(deque)
_login_attempts_lock = threading.Lock()
_LOGIN_ATTEMPT_LIMIT = 5
_LOGIN_WINDOW_SECONDS = 15 * 60


def get_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {'csrf_token': get_csrf_token}


@app.before_request
def protect_requests():
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
        expected = session.get('_csrf_token', '')
        supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description='Invalid or missing CSRF token.')

    if request.endpoint == 'login' and request.method == 'POST':
        now = time.monotonic()
        client_key = request.remote_addr or 'unknown'
        with _login_attempts_lock:
            attempts = _login_attempts[client_key]
            while attempts and now - attempts[0] >= _LOGIN_WINDOW_SECONDS:
                attempts.popleft()
            if len(attempts) >= _LOGIN_ATTEMPT_LIMIT:
                return 'Too many login attempts. Try again in 15 minutes.', 429
            attempts.append(now)


def clear_login_attempts(client_key):
    with _login_attempts_lock:
        _login_attempts.pop(client_key, None)


def normalize_language(language):
    if not language or not isinstance(language, str):
        return None
    return SUPPORTED_LANGUAGES.get(language.strip().lower())


def validate_workspace_request(payload):
    """Validate the language and source fields used by a workspace request.

    The workspace UI uses display names (for example, ``C++``), while the
    analysis pipeline accepts canonical internal names (``cpp``). Return the
    display name here because this helper is also used by the workspace API
    contract and its tests.
    """
    if not isinstance(payload, dict):
        return None, None, "Request payload must be an object."

    raw_language = payload.get("language", "")
    raw_language = raw_language.strip() if isinstance(raw_language, str) else ""
    normalized = normalize_language(raw_language)
    display_names = {"c": "C", "cpp": "C++", "python": "Python", "java": "Java"}

    if normalized is None:
        return None, None, f"Unsupported language: '{raw_language}'. Allowed: C, C++, Python, Java."

    source_code = payload.get("source_code")
    if not isinstance(source_code, str) or not source_code.strip():
        return display_names[normalized], "", "Source code cannot be empty."

    return display_names[normalized], source_code, None


@login_manager.user_loader
def load_user(user_id):
    return User.get(user_id)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.authenticate(username, password)
        if user:
            clear_login_attempts(request.remote_addr or 'unknown')
            login_user(user)
            return redirect(url_for('index'))
        flash('Invalid username or password.', 'error')
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        password_error = validate_password(password)
        if not username or not password:
            flash('All fields are required.', 'error')
        elif len(username) < 3 or len(username) > 32 or not all(ch.isalnum() or ch in '._-' for ch in username):
            flash('Username must be 3–32 characters and use only letters, numbers, dots, underscores, or hyphens.', 'error')
        elif password_error:
            flash(password_error, 'error')
        elif User.register(username, password):
            flash('Account created successfully! Please log in.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Username already exists.', 'error')
    return render_template('register.html')


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


def run_c_cpp_pipeline(code, is_cpp=False):
    lexer = build_c_lexer()
    lexer.input(code)
    tokens_list = []
    while True:
        tok = lexer.token()
        if not tok:
            break
        tokens_list.append({"type": tok.type, "value": str(tok.value), "line": tok.lineno})

    if lexer.errors:
        return {"success": False, "errors": lexer.errors, "stage": "Lexical Analysis"}

    c_parser.errors = []
    parse_lexer = build_c_lexer()
    parse_lexer.lineno = 1
    ast = c_parser.parse(code, lexer=parse_lexer, tracking=True)
    if c_parser.errors:
        return {"success": False, "errors": c_parser.errors, "stage": "Syntax Analysis"}

    semantic = SemanticAnalyzer()
    symbols, sem_errors = semantic.analyze(ast)
    if sem_errors:
        return {"success": False, "errors": sem_errors, "stage": "Semantic Analysis"}

    source_lines = code.splitlines()
    sec_engine = CCppSecurityEngine(ast, symbols, source_lines, is_cpp=is_cpp)
    findings, risk_profile = sec_engine.analyze()

    symbol_data = [
        {"name": s.name, "type": s.data_type, "scope": s.scope, "line": s.line, "init": s.initialized}
        for s in symbols
    ]

    src_lang = "cpp" if is_cpp else "c"
    translations = get_all_conversions(code, src_lang)

    return {
        "success": True,
        "language": "C++" if is_cpp else "C",
        "tokens": tokens_list,
        "ast": ast.to_dict() if ast else {},
        "symbols": symbol_data,
        "findings": findings,
        "risk_profile": risk_profile,
        "translations": translations
    }


def run_pipeline(code, language=None):
    if not language:
        return {
            "success": False,
            "errors": ["Please select a programming language (C, C++, Python, or Java) before analyzing."],
            "stage": "Language Selection"
        }

    lang = normalize_language(language)
    if lang == "c":
        return run_c_cpp_pipeline(code, is_cpp=False)
    elif lang == "cpp":
        return run_c_cpp_pipeline(code, is_cpp=True)
    elif lang == "python":
        res = analyze_python_code(code)
        res["language"] = "Python"
        if res.get("success"):
            res["translations"] = get_all_conversions(code, "python")
        return res
    elif lang == "java":
        res = analyze_java_code(code)
        res["language"] = "Java"
        if res.get("success"):
            res["translations"] = get_all_conversions(code, "java")
        return res
    else:
        return {
            "success": False,
            "errors": [f"Unsupported target language '{language}'. Please select C, C++, Python, or Java."],
            "stage": "Language Selection"
        }


@app.route('/')
@login_required
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
@login_required
def analyze():
    code = ""
    snapshot_id = ""
    data = request.get_json(silent=True) or {}
    language = request.form.get('language') or data.get('language')

    if 'file' in request.files and request.files['file'].filename != '':
        f = request.files['file']
        ext = os.path.splitext(f.filename)[1].lower()
        if not language:
            if ext == '.c':
                language = 'c'
            elif ext in ['.cpp', '.cc', '.cxx', '.h', '.hpp']:
                language = 'cpp'
            elif ext == '.py':
                language = 'python'
            elif ext == '.java':
                language = 'java'
            else:
                return jsonify({
                    "success": False,
                    "errors": ["Unsupported file type. Please upload a .c, .cpp, .java, or .py source file."]
                }), 400
        code = f.read().decode('utf-8', errors='replace')
    else:
        source_payload = data if data else request.form
        code = source_payload.get('code', '')
        snapshot_id = str(source_payload.get('snapshot_id', ''))

    normalized_lang = normalize_language(language)
    if not normalized_lang:
        return jsonify({
            "success": False,
            "errors": ["Please select a valid target programming language (C, C++, Python, or Java) first."]
        }), 400

    if not isinstance(code, str) or not code.strip():
        return jsonify({
            "success": False,
            "errors": ["Input code is empty. Please enter or upload code to analyze."]
        }), 400

    result = run_pipeline(code, language=normalized_lang)
    if result.get("success"):
        re_findings = analyze_values_with_re(code, result.get("language", "General"))
        result["findings"] = merge_and_deduplicate_findings(
            result.get("findings", []),
            re_findings,
        )
        result["risk_profile"] = calculate_risk_profile(result["findings"])
        # Detailed analysis (CWE, why, impact, secure code) + code-specific recommendations.
        result["findings"] = enrich_findings(result["findings"], code, normalized_lang)
        result["security_recommendations"] = build_security_recommendations(
            result["findings"], code, normalized_lang
        )

        result["ai_suggestions"] = generate_remediation_suggestions(
            code,
            result.get("language", normalized_lang),
            result.get("findings", []),
        )
        hardened_trans, trans_security = harden_translations(
            result.get("translations", {}),
            result.get("language", normalized_lang),
            result.get("findings", []),
        )
        result["translations"] = hardened_trans
        result["translation_security"] = trans_security
        
        result["workspace_meta"] = {
            "analyzed_language": result.get("language"),
            "line_count": len(code.splitlines()),
            "snapshot_id": snapshot_id,
        }
    return jsonify(result)


def collect_findings(code, language):
    """Run the normal analysis pipeline and return (result, enriched findings).

    Uses the same engines and merge/dedup step as /analyze so both versions in a
    before/after comparison are judged by identical rules.
    """
    result = run_pipeline(code, language=language)
    if not result.get("success"):
        return result, None
    merged = merge_and_deduplicate_findings(
        result.get("findings", []),
        analyze_values_with_re(code, result.get("language", "General")),
    )
    return result, enrich_findings(merged, code, language)


@app.route('/compare', methods=['POST'])
@login_required
def compare():
    data = request.get_json(silent=True) or {}
    normalized_lang = normalize_language(data.get('language'))
    if not normalized_lang:
        return jsonify({
            "success": False,
            "errors": ["Please select a valid target programming language (C, C++, Python, or Java) first."]
        }), 400

    original = data.get('original_code')
    corrected = data.get('corrected_code')
    for label, src in (("Original", original), ("Corrected", corrected)):
        if not isinstance(src, str) or not src.strip():
            return jsonify({"success": False, "errors": [f"{label} code is empty."]}), 400

    before_res, before_findings = collect_findings(original, normalized_lang)
    if before_findings is None:
        return jsonify({
            "success": False,
            "stage": f"Original code – {before_res.get('stage', 'Analysis')}",
            "errors": before_res.get("errors", ["Original code could not be analyzed."]),
        }), 400
    after_res, after_findings = collect_findings(corrected, normalized_lang)
    if after_findings is None:
        return jsonify({
            "success": False,
            "stage": f"Corrected code – {after_res.get('stage', 'Analysis')}",
            "errors": after_res.get("errors", ["Corrected code could not be analyzed."]),
        }), 400

    comparison = compare_analyses(before_findings, after_findings)
    comparison["success"] = True
    comparison["language"] = before_res.get("language")
    comparison["after_findings"] = after_findings
    return jsonify(comparison)


@app.route('/export-pdf', methods=['POST'])
@login_required
def export_pdf():
    data = request.get_json(force=True)
    findings = data.get('findings', [])
    language = data.get('language', 'General')
    risk = data.get('risk_profile') or calculate_risk_profile(findings)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle('DocTitle', parent=styles['Heading1'], fontSize=18, textColor=colors.HexColor('#0F172A'), spaceAfter=4)
    meta_style = ParagraphStyle('DocMeta', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor('#64748B'))
    story.append(Paragraph(f"Secure Compiler — {_x(str(language))} Vulnerability & Risk Audit", title_style))
    story.append(Paragraph(f"Auditor: <b>{_x(current_user.username)}</b> &nbsp;|&nbsp; Target Language: <b>{_x(str(language))}</b> &nbsp;|&nbsp; Static AST & High-to-High Engine", meta_style))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#E2E8F0'), spaceBefore=2, spaceAfter=12))

    risk_color_hex = risk.get('pdf_color', '#10B981')
    risk_banner_data = [
        [
            Paragraph(f"<font size=11 color='#FFFFFF'><b>OVERALL PROGRAM RISK EVALUATION</b></font>", styles['Normal']),
            Paragraph(f"<font size=13 color='#FFFFFF'><b>{risk.get('level', 'CLEAN')} ({risk.get('score', 0)}/100)</b></font>", styles['Normal'])
        ],
        [
            Paragraph(f"<font size=9 color='#FFFFFF'>{_x(str(risk.get('summary', '')))}</font>", styles['Normal']),
            Paragraph(f"<font size=9 color='#FFFFFF'>High: {risk.get('counts', {}).get('HIGH', 0)} | Med: {risk.get('counts', {}).get('MEDIUM', 0)} | Total: {risk.get('total_findings', 0)}</font>", styles['Normal'])
        ]
    ]
    banner_table = Table(risk_banner_data, colWidths=[340, 200])
    banner_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor(risk_color_hex)),
        ('PADDING', (0, 0), (-1, -1), 8),
        ('ALIGN', (1, 0), (1, -1), 'RIGHT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(banner_table)
    if risk.get('explanation'):
        expl_style = ParagraphStyle('RiskExpl', parent=styles['Normal'], fontSize=8, textColor=colors.HexColor('#475569'))
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>Why this score:</b> " + " ".join(_x(str(e)) for e in risk['explanation']), expl_style))
    story.append(Spacer(1, 15))

    heading2 = ParagraphStyle('SectionHeading', parent=styles['Heading2'], fontSize=12, textColor=colors.HexColor('#1E293B'), spaceBefore=6, spaceAfter=6)
    story.append(Paragraph("Identified Vulnerable Lexemes & Weak Points", heading2))

    if not findings:
        clean_box = Table([[Paragraph("<font size=10 color='#065F46'>No vulnerabilities detected! The code parsed and compiled cleanly without triggering any known threat rules.</font>", styles['Normal'])]], colWidths=[540])
        clean_box.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#ECFDF5')),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#A7F3D0')),
            ('PADDING', (0, 0), (-1, -1), 10)
        ]))
        story.append(clean_box)
    else:
        table_data = [["Rule ID", "Sev.", "Line", "Vulnerable Lexeme", "Weak Point & Solution"]]
        for f in findings:
            sev_color = "#DC2626" if f['severity'] in ("CRITICAL", "HIGH") else ("#D97706" if f['severity'] == "MEDIUM" else "#2563EB")
            cwe_txt = f" &nbsp;<font size=7 color='#7C3AED'>{_x(str(f['cwe']))}</font>" if f.get('cwe') else ""
            why_txt = f"<br/><font size=7><b>Why:</b> {_x(str(f['why']))}</font>" if f.get('why') else ""
            table_data.append([
                f['rule_id'],
                Paragraph(f"<font color='{sev_color}'><b>{f['severity']}</b></font>", styles['Normal']),
                str(f['line']),
                Paragraph(f"<font face='Courier' size=8 color='#B91C1C'><b>{_x(str(f.get('lexeme', 'N/A')))}</b></font><br/><font size=7 color='#64748B'>{_x(str(f['evidence']))}</font>", styles['Normal']),
                Paragraph(f"<b>{_x(str(f['title']))}</b>{cwe_txt}<br/><font size=8><b>Explanation:</b> {_x(str(f['description']))}</font>{why_txt}<br/><font size=7 color='#047857'><b>Solution:</b> {_x(str(f.get('solution') or f['recommendation']))}</font>", styles['Normal'])
            ])

        t = Table(table_data, colWidths=[55, 45, 30, 160, 250])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')])
        ]))
        story.append(t)

    doc.build(story)
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name=f"secure_compiler_{language}_audit.pdf", mimetype='application/pdf')


if __name__ == '__main__':
    debug_enabled = os.environ.get("FLASK_DEBUG", "false").strip().lower() in {
        "1", "true", "yes", "on"
    }
    app.run(debug=debug_enabled, port=5000)
