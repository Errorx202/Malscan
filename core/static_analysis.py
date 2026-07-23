"""
Static Analysis Engine
-----------------------
Performs file hashing, Shannon entropy calculation (to detect packed/
encrypted/obfuscated binaries), and PE (Portable Executable) header
inspection for Windows executables.

No code is executed at any point — this is purely static (file-based)
analysis, which is the safe, standard first step in malware triage.
"""

import hashlib
import math
import os
from collections import Counter

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False


def compute_hashes(filepath):
    """Return MD5, SHA1, SHA256 hashes of a file. These act as unique
    fingerprints used to check against known-malware hash databases
    (e.g. VirusTotal, NSRL)."""
    hashes = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0-8) of a byte sequence.

    Why it matters: normal executable code/text sits around 4-6.
    Packed, encrypted, or compressed malware payloads typically read
    close to 7.5-8.0, because packing/encryption flattens the byte
    distribution. High entropy is a strong red flag during triage.
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def file_entropy(filepath: str) -> float:
    with open(filepath, "rb") as f:
        data = f.read()
    return shannon_entropy(data)


def analyze_pe(filepath: str) -> dict:
    """Parse PE header metadata: sections, entropy per section,
    imported DLLs/functions, timestamps, and suspicious indicators.
    Returns {'is_pe': False} for non-PE files (e.g. scripts, docs)."""
    result = {"is_pe": False}

    if not PEFILE_AVAILABLE:
        result["error"] = "pefile not installed"
        return result

    try:
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories()
        result["is_pe"] = True

        result["compile_timestamp"] = pe.FILE_HEADER.TimeDateStamp
        result["machine_type"] = hex(pe.FILE_HEADER.Machine)
        result["is_dll"] = pe.is_dll()
        result["is_exe"] = pe.is_exe()

        # Section-level entropy — malware often hides a packed payload
        # in a single high-entropy section while others look normal.
        sections = []
        for section in pe.sections:
            name = section.Name.decode(errors="ignore").strip("\x00")
            sec_entropy = section.get_entropy()
            sections.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(sec_entropy, 3),
                "suspicious": sec_entropy > 7.2,
            })
        result["sections"] = sections

        # Imported functions — certain APIs are commonly abused by
        # malware (process injection, keylogging, network C2, etc.)
        suspicious_apis = {
            "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory",
            "CreateRemoteThread", "SetWindowsHookEx", "GetAsyncKeyState",
            "URLDownloadToFile", "WinExec", "ShellExecute",
            "InternetOpen", "RegSetValue", "CryptEncrypt",
        }
        found_apis = set()
        imported_dlls = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(errors="ignore")
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    if imp.name:
                        fname = imp.name.decode(errors="ignore")
                        if fname in suspicious_apis:
                            found_apis.add(fname)

        result["imported_dlls"] = imported_dlls
        result["suspicious_apis_found"] = sorted(found_apis)

        # Simple heuristic risk indicators
        indicators = []
        if any(s["suspicious"] for s in sections):
            indicators.append("High-entropy section (possible packing/encryption)")
        if len(found_apis) >= 3:
            indicators.append(f"{len(found_apis)} suspicious API imports")
        if result.get("compile_timestamp", 0) == 0:
            indicators.append("Zero/stripped compile timestamp")

        result["heuristic_indicators"] = indicators
        pe.close()

    except Exception as e:
        result["error"] = str(e)

    return result


def analyze_file(filepath: str) -> dict:
    """Run the full static analysis pipeline on a single file."""
    if not os.path.isfile(filepath):
        raise FileNotFoundError(filepath)

    size = os.path.getsize(filepath)
    hashes = compute_hashes(filepath)
    entropy = file_entropy(filepath)
    pe_info = analyze_pe(filepath)

    return {
        "filepath": filepath,
        "filename": os.path.basename(filepath),
        "size_bytes": size,
        "hashes": hashes,
        "overall_entropy": entropy,
        "entropy_flag": entropy > 7.2,
        "pe_info": pe_info,
    }
