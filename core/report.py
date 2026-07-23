"""
Report Generator
------------------
Combines static analysis + YARA findings into a single risk-scored
report, similar to a VirusTotal-style summary.
"""

import json
import datetime


def compute_risk_score(static_result: dict, yara_matches: list) -> dict:
    """Very simple weighted heuristic risk scoring (0-100).
    This is intentionally transparent/explainable rather than a black
    box, since the point of the project is to demonstrate reasoning
    about *why* a file is risky."""
    score = 0
    reasons = []

    if static_result.get("entropy_flag"):
        score += 25
        reasons.append(f"Overall file entropy is high ({static_result['overall_entropy']}/8.0)")

    pe_info = static_result.get("pe_info", {})
    if pe_info.get("is_pe"):
        indicators = pe_info.get("heuristic_indicators", [])
        score += 15 * len(indicators)
        reasons.extend(indicators)

        n_apis = len(pe_info.get("suspicious_apis_found", []))
        if n_apis:
            reasons.append(f"Imports {n_apis} suspicious Windows API(s): "
                            f"{', '.join(pe_info['suspicious_apis_found'])}")

    severity_weight = {"high": 30, "medium": 15, "low": 5, "info": 0, "unknown": 5}
    for match in yara_matches:
        w = severity_weight.get(match["severity"], 5)
        score += w
        reasons.append(f"YARA rule matched: {match['rule']} ({match['severity']}) - {match['description']}")

    score = min(score, 100)

    if score >= 70:
        verdict = "MALICIOUS (high confidence)"
    elif score >= 40:
        verdict = "SUSPICIOUS"
    elif score >= 15:
        verdict = "LOW RISK"
    else:
        verdict = "CLEAN (no indicators found)"

    return {"score": score, "verdict": verdict, "reasons": reasons}


def build_report(static_result: dict, yara_matches: list) -> dict:
    risk = compute_risk_score(static_result, yara_matches)
    return {
        "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
        "file": static_result["filename"],
        "filepath": static_result["filepath"],
        "size_bytes": static_result["size_bytes"],
        "hashes": static_result["hashes"],
        "entropy": static_result["overall_entropy"],
        "pe_analysis": static_result["pe_info"],
        "yara_matches": yara_matches,
        "risk_assessment": risk,
    }


def save_report_json(report: dict, out_path: str):
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)


def print_report_console(report: dict):
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console = Console()
    risk = report["risk_assessment"]

    color = "red" if risk["score"] >= 70 else "yellow" if risk["score"] >= 40 else "green"

    console.print(Panel(
        f"[bold]{report['file']}[/bold]\n"
        f"SHA256: {report['hashes']['sha256']}\n"
        f"Size: {report['size_bytes']} bytes | Entropy: {report['entropy']}/8.0",
        title="File Info", border_style="blue"
    ))

    console.print(Panel(
        f"[bold {color}]{risk['verdict']}[/bold {color}]\n"
        f"Risk Score: {risk['score']}/100",
        title="Verdict", border_style=color
    ))

    if risk["reasons"]:
        table = Table(title="Indicators Found")
        table.add_column("Reason", style="white")
        for r in risk["reasons"]:
            table.add_row(r)
        console.print(table)
    else:
        console.print("[green]No suspicious indicators found.[/green]")
