"""Phase 4: Merge, deduplicate, and score static findings alongside secret findings."""

from typing import Any, Dict, List


SEVERITY_WEIGHTS = {
    "CRITICAL": 35,
    "HIGH": 25,
    "MEDIUM": 12,
    "LOW": 5,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}


def merge_and_deduplicate_findings(
    existing_findings: List[Dict[str, Any]],
    secret_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Merge legacy static findings with secret findings without double-counting the same line/secret."""
    merged: List[Dict[str, Any]] = []
    seen_signatures = set()
    secret_lines = set()

    for sf in secret_findings or []:
        line = int(sf.get("line", 0))
        rule_id = str(sf.get("rule_id", ""))
        masked = str(sf.get("evidence_masked") or sf.get("lexeme") or "")
        sig = (line, rule_id, masked)
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)
        secret_lines.add(line)
        merged.append(sf)

    for ef in existing_findings or []:
        line = int(ef.get("line", 0))
        rule_id = str(ef.get("rule_id", ""))
        title_lower = str(ef.get("title", "")).lower()
        if line in secret_lines and any(
            kw in title_lower or kw in rule_id.lower()
            for kw in ("password", "secret", "token", "api_key", "apikey", "credential", "hardcoded")
        ):
            continue
        lex = str(ef.get("lexeme", ""))
        sig = (line, rule_id, lex)
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)
        merged.append(ef)

    merged.sort(key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity", "LOW")).upper(), 9), int(item.get("line", 0))))
    return merged


# Score bands. The level is always read from the final score, so a score and
# its label can never disagree.
RISK_BANDS = [
    # (level, min_score, max_score, colour)
    ("CRITICAL", 75, 100, "#DC2626"),
    ("HIGH", 45, 74, "#EF4444"),
    ("MEDIUM", 20, 44, "#F59E0B"),
    ("LOW", 1, 19, "#3B82F6"),
]

# The most severe finding sets the lowest and highest score allowed:
#   - floor:   one HIGH issue can never be reported as "Low risk"
#   - ceiling: any number of LOW issues can never be reported as "High risk"
SEVERITY_SCORE_LIMITS = {
    "CRITICAL": (75, 100),
    "HIGH": (45, 100),
    "MEDIUM": (20, 74),
    "LOW": (1, 44),
}


def _band_for_score(score: int):
    for level, lo, hi, colour in RISK_BANDS:
        if lo <= score <= hi:
            return level, lo, hi, colour
    return "CLEAN", 0, 0, "#10B981"


def calculate_risk_profile(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculate a deterministic 0-100 risk score, its category, and why it was assigned.

    Scoring logic (same input always gives the same score):
      1. Every finding adds a fixed weight for its severity
         (CRITICAL 35, HIGH 25, MEDIUM 12, LOW 5).
      2. The total is clamped to the range allowed by the most severe finding
         (see SEVERITY_SCORE_LIMITS) and to 100.
      3. The category comes from the score band:
         CRITICAL 75-100, HIGH 45-74, MEDIUM 20-44, LOW 1-19, CLEAN 0.
    """
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    raw_score = 0

    for f in findings or []:
        sev = str(f.get("severity", "LOW")).upper()
        if sev not in counts:
            sev = "LOW"
        counts[sev] += 1
        raw_score += SEVERITY_WEIGHTS.get(sev, 5)

    total = len(findings or [])
    high_plus = counts["CRITICAL"] + counts["HIGH"]
    worst = next((s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[s]), None)

    explanation: List[str] = []
    breakdown: List[Dict[str, Any]] = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if counts[sev]:
            pts = counts[sev] * SEVERITY_WEIGHTS[sev]
            breakdown.append({"severity": sev, "count": counts[sev], "weight": SEVERITY_WEIGHTS[sev], "points": pts})
            explanation.append(
                f"{counts[sev]} {sev.title()} issue{'s' if counts[sev] != 1 else ''} × {SEVERITY_WEIGHTS[sev]} points = {pts}"
            )

    if worst is None:
        score = 0
        explanation.append("No vulnerabilities or exposed secrets were found, so the score is 0.")
    else:
        floor, ceiling = SEVERITY_SCORE_LIMITS[worst]
        score = max(floor, min(raw_score, ceiling, 100))
        explanation.append(f"Weighted total = {raw_score} points.")
        if score > raw_score:
            explanation.append(
                f"The most severe issue is {worst.title()}, so the score is raised to at least {floor}."
            )
        elif score < raw_score:
            if ceiling < 100:
                explanation.append(
                    f"The most severe issue is only {worst.title()}, so the score is capped at {ceiling}."
                )
            else:
                explanation.append("The score is capped at the maximum of 100.")

    level, band_lo, band_hi, pdf_color = _band_for_score(score)
    if level != "CLEAN":
        explanation.append(f"A score of {score} falls in the {level.title()} band ({band_lo}–{band_hi}).")

    if level == "CLEAN":
        summary = "No security vulnerabilities or exposed secrets were detected."
    elif level == "CRITICAL":
        summary = f"Critical exposure detected ({high_plus} high/critical issues). Immediate remediation required."
    elif level == "HIGH":
        summary = f"High-risk security issues detected ({high_plus} high/critical, {counts['MEDIUM']} medium)."
    elif level == "MEDIUM":
        summary = f"Medium-risk security weaknesses detected ({total} total findings)."
    else:
        summary = f"Low-severity advisory findings detected ({total} total)."

    ui_counts = {
        "CRITICAL": counts["CRITICAL"],
        "HIGH": counts["HIGH"] + counts["CRITICAL"],
        "MEDIUM": counts["MEDIUM"],
        "LOW": counts["LOW"],
    }

    return {
        "score": score,
        "level": level,
        "pdf_color": pdf_color,
        "summary": summary,
        "counts": ui_counts,
        "severity_counts": dict(counts),
        "total_findings": total,
        "raw_points": raw_score,
        "breakdown": breakdown,
        "explanation": explanation,
        "bands": [{"level": b[0], "min": b[1], "max": b[2]} for b in RISK_BANDS],
    }
