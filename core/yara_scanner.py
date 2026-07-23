"""
YARA Rule Scanner
------------------
Compiles a YARA rule set and scans files/directories against it,
just like the signature-scanning component of a real antivirus engine.
"""

import os
import yara


def load_rules(rules_path: str):
    """Compile YARA rules from a .yar file or a directory of .yar files."""
    if os.path.isdir(rules_path):
        filepaths = {}
        for fname in os.listdir(rules_path):
            if fname.endswith((".yar", ".yara")):
                key = os.path.splitext(fname)[0]
                filepaths[key] = os.path.join(rules_path, fname)
        return yara.compile(filepaths=filepaths)
    else:
        return yara.compile(filepath=rules_path)


def scan_file(compiled_rules, filepath: str) -> list:
    """Scan a single file, return list of matches with metadata."""
    matches = compiled_rules.match(filepath)
    results = []
    for m in matches:
        results.append({
            "rule": m.rule,
            "severity": m.meta.get("severity", "unknown"),
            "category": m.meta.get("category", "unknown"),
            "description": m.meta.get("description", ""),
            "matched_strings": [
                s.identifier for s in m.strings
            ] if hasattr(m, "strings") else [],
        })
    return results


def scan_directory(compiled_rules, directory: str) -> dict:
    """Scan every file in a directory (non-recursive) and return
    a mapping of filepath -> match list (only files with matches included)."""
    findings = {}
    for fname in os.listdir(directory):
        fpath = os.path.join(directory, fname)
        if os.path.isfile(fpath):
            matches = scan_file(compiled_rules, fpath)
            if matches:
                findings[fpath] = matches
    return findings
