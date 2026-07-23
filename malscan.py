#!/usr/bin/env python3
"""
MalScan - Educational Malware Detection & Analysis Toolkit
=============================================================
A CLI toolkit demonstrating core techniques used by real antivirus /
EDR products, built for research/educational purposes:

  1. Static Analysis   - hashing, entropy, PE header inspection
  2. YARA Scanning     - signature-based pattern matching
  3. Behavioral Monitor - real-time ransomware-pattern detection
  4. Reporting         - risk-scored, human-readable + JSON reports

Usage:
    python malscan.py scan <file>                 # analyze a single file
    python malscan.py scandir <directory>         # scan every file in a folder
    python malscan.py monitor <directory> [secs]  # watch a folder for ransomware-like behavior
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import static_analysis, yara_scanner, report

RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "sample_rules.yar")
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")


def cmd_scan(filepath):
    print(f"[*] Analyzing: {filepath}\n")
    static_result = static_analysis.analyze_file(filepath)

    rules = yara_scanner.load_rules(RULES_PATH)
    yara_matches = yara_scanner.scan_file(rules, filepath)

    rep = report.build_report(static_result, yara_matches)
    report.print_report_console(rep)

    os.makedirs(REPORTS_DIR, exist_ok=True)
    out_name = f"{static_result['filename']}_report.json"
    out_path = os.path.join(REPORTS_DIR, out_name)
    report.save_report_json(rep, out_path)
    print(f"\n[*] Full JSON report saved to: {out_path}")


def cmd_scandir(directory):
    print(f"[*] Scanning directory: {directory}\n")
    rules = yara_scanner.load_rules(RULES_PATH)
    os.makedirs(REPORTS_DIR, exist_ok=True)

    files = [f for f in os.listdir(directory) if os.path.isfile(os.path.join(directory, f))]
    if not files:
        print("[!] No files found in directory.")
        return

    for fname in files:
        fpath = os.path.join(directory, fname)
        static_result = static_analysis.analyze_file(fpath)
        yara_matches = yara_scanner.scan_file(rules, fpath)
        rep = report.build_report(static_result, yara_matches)
        report.print_report_console(rep)
        out_path = os.path.join(REPORTS_DIR, f"{fname}_report.json")
        report.save_report_json(rep, out_path)
        print()

    print(f"[*] All reports saved to: {REPORTS_DIR}")


def cmd_monitor(directory, duration):
    print(f"[*] Monitoring {directory} for {duration}s (ransomware-like behavior detection)...")
    print("[*] Try creating/renaming/deleting several files quickly to trigger an alert.\n")

    def alert(alert_type, message):
        print(f"[ALERT] [{alert_type}] {message}")

    from core import behavior_monitor
    behavior_monitor.monitor_directory(directory, duration, alert)
    print("\n[*] Monitoring window ended.")


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    command = sys.argv[1]

    if command == "scan":
        cmd_scan(sys.argv[2])
    elif command == "scandir":
        cmd_scandir(sys.argv[2])
    elif command == "monitor":
        duration = int(sys.argv[3]) if len(sys.argv) > 3 else 15
        cmd_monitor(sys.argv[2], duration)
    else:
        print(f"Unknown command: {command}")
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
