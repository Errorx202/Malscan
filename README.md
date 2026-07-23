# 🛡️ MalScan — Malware Detection & Analysis Toolkit

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-educational-orange)

An educational, research-level toolkit that demonstrates the core detection
techniques used inside real antivirus and EDR (Endpoint Detection & Response)
products. Built entirely for **defensive/educational** purposes — it contains
no actual malicious code; test samples simulate malware *characteristics*
only (text patterns, random high-entropy bytes).

> ⚠️ **Disclaimer**: This project is for learning and research only. It does
> not create, distribute, or execute malware. All sample files under
> `test_samples/` are harmless and only mimic patterns that real malware
> exhibits, to demonstrate detection logic safely.

## Why this project

Modern malware defense relies on layered detection, not a single technique.
This toolkit implements four of the most important layers:

| Layer | Real-world equivalent | What it catches |
|---|---|---|
| Static Analysis | File hashing (VirusTotal), entropy analysis | Known bad files, packed/encrypted payloads |
| YARA Scanning | Signature engines used by every major AV | Known malicious string/byte patterns |
| Behavioral Monitor | EDR / ransomware protection | Novel threats with no known signature |
| Risk Scoring & Reporting | SOC analyst triage report | Explainable, prioritized verdict |

## Architecture

```
malware_toolkit/
├── malscan.py              # CLI entry point
├── core/
│   ├── static_analysis.py  # Hashing, entropy, PE header parsing
│   ├── yara_scanner.py     # YARA rule compilation & scanning
│   ├── behavior_monitor.py # Real-time filesystem behavior monitoring
│   └── report.py           # Risk scoring + report generation
├── rules/
│   └── sample_rules.yar    # YARA signatures (ransomware, obfuscation, C2, keyloggers)
├── test_samples/           # Harmless simulated test files
└── reports/                # Generated JSON reports
```

## How each module works

### 1. Static Analysis (`core/static_analysis.py`)
- Computes MD5/SHA1/SHA256 hashes (fingerprinting).
- Calculates **Shannon entropy** — normal code sits around 4-6 bits/byte;
  packed or encrypted malware payloads read 7.5-8.0. High entropy is one of
  the strongest, most language-agnostic red flags in malware triage.
- Parses **PE headers** (for Windows executables) using `pefile`: section-level
  entropy, imported DLLs, and a curated list of Windows APIs frequently abused
  by malware (`VirtualAllocEx`, `CreateRemoteThread`, `SetWindowsHookEx`, etc.
  — associated with process injection, keylogging, and persistence).

### 2. YARA Scanning (`core/yara_scanner.py`, `rules/sample_rules.yar`)
YARA is the industry-standard pattern-matching language used by real AV
engines, threat intel platforms, and incident responders. This project ships
5 custom rules detecting:
- Ransomware ransom-note language
- Obfuscated/encoded PowerShell (common in fileless malware)
- Command-and-control (C2) network indicators
- Keylogger-associated API/string patterns
- The standard EICAR test string (industry-standard, harmless AV test file)

### 3. Behavioral Monitor (`core/behavior_monitor.py`)
Signatures only catch *known* threats. This module watches a directory in
real time (via `watchdog`) and flags **behavior**, catching novel/zero-day
ransomware that has no signature yet:
- **Burst detection**: N+ filesystem events within a sliding time window
  (mass file modification is the hallmark of ransomware encrypting a drive).
- **Suspicious extensions**: files renamed to `.locked`, `.encrypted`, etc.

### 4. Risk Scoring & Reporting (`core/report.py`)
Combines all signals into a transparent, weighted 0-100 risk score with a
human-readable list of *why* each point was assigned (not a black box) —
plus a JSON report suitable for logging/SIEM ingestion.

## Installation

```bash
git clone https://github.com/<your-username>/malscan.git
cd malscan

# (recommended) create a virtual environment
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

## Usage

```bash
# Analyze a single file
python3 malscan.py scan test_samples/suspicious_script.ps1

# Scan every file in a directory
python3 malscan.py scandir test_samples

# Monitor a directory for ransomware-like behavior for 30 seconds
python3 malscan.py monitor /path/to/watch 30
```

## Sample Results

| Test file | Verdict | Key indicator |
|---|---|---|
| `fake_ransom_note.txt` | LOW RISK (30/100) | YARA: ransom-note language |
| `suspicious_script.ps1` | LOW RISK (30/100) | YARA: PowerShell obfuscation |
| `high_entropy_blob.bin` | LOW RISK (25/100) | Entropy 7.996/8.0 |
| `clean_document.txt` | CLEAN (0/100) | No indicators |
| `eicar_test.txt` | Flagged (info) | YARA: EICAR standard test string |

Behavioral monitor test: rapidly creating 12 files + renaming 5 to `.locked`
triggered both a `BURST_ACTIVITY` alert and 5 `SUSPICIOUS_EXTENSION` alerts
in real time.

## Possible Extensions (future work)
- Integrate with the free VirusTotal API to cross-check hashes.
- Add a Streamlit/Flask web dashboard for the reports.
- Sandbox dynamic analysis (actually running suspicious samples in an
  isolated VM) — significantly more complex and requires strict isolation.
- Machine-learning-based classification using PE header features as inputs.

## Ethics & Safety Note
No real malware is included, downloaded, or executed anywhere in this
project. All "suspicious" test samples contain only text patterns or random
bytes designed to *trigger* the same detection logic that real malware
would trigger, without carrying any actual payload.

## Contributing
Issues and pull requests are welcome — especially new YARA rules, additional
heuristics, or a web dashboard for reports.

## License
This project is licensed under the [MIT License](LICENSE).
