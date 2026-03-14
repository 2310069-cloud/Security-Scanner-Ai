"""
report/report_generator.py
--------------------------
Aggregates scan findings from all scanners and produces a structured,
risk-levelled vulnerability report.
"""

from datetime import datetime


RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2}
RISK_COLORS = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#22c55e"}


def generate_report(url: str, findings: list) -> dict:
    """
    Takes the raw findings list and produces a full vulnerability report dict.
    
    Report structure:
    {
        "url": str,
        "scanned_at": str (ISO timestamp),
        "overall_risk": str,
        "summary": {
            "total": int,
            "high": int,
            "medium": int,
            "low": int,
        },
        "findings": [ { category, description, risk, details }, ... ]
    }
    """
    # Count by risk level
    high_count   = sum(1 for f in findings if f.get("risk") == "High")
    medium_count = sum(1 for f in findings if f.get("risk") == "Medium")
    low_count    = sum(1 for f in findings if f.get("risk") == "Low")

    # Overall risk: determined by worst finding
    if high_count > 0:
        overall_risk = "High"
    elif medium_count > 0:
        overall_risk = "Medium"
    else:
        overall_risk = "Low"

    # Sort findings: High first, then Medium, then Low
    sorted_findings = sorted(
        findings,
        key=lambda f: RISK_ORDER.get(f.get("risk", "Low"), 2)
    )

    return {
        "url": url,
        "scanned_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "overall_risk": overall_risk,
        "summary": {
            "total":  len(findings),
            "high":   high_count,
            "medium": medium_count,
            "low":    low_count,
        },
        "findings": sorted_findings,
    }
