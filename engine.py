#!/usr/bin/env python3
"""ByteScope Ultimate v5 advanced static malware-triage engine."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import ssl
import struct
import subprocess
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


VERSION = "5.0"
MAX_FILE_SIZE = 300 * 1024 * 1024
SCAN_LIMIT = 120 * 1024 * 1024
ARCHIVE_MEMBER_LIMIT = 30 * 1024 * 1024
ARCHIVE_TOTAL_LIMIT = 100 * 1024 * 1024
EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

SIGNATURES = [
    (b"MZ", "Windows PE Executable", [".exe", ".dll", ".sys", ".scr"]),
    (b"\x7fELF", "Linux ELF Executable", ["", ".elf", ".bin", ".so"]),
    (b"%PDF", "PDF Document", [".pdf"]),
    (b"PK\x03\x04", "ZIP-based Archive / Office / JAR / APK",
     [".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"]),
    (b"\xff\xd8\xff", "JPEG Image", [".jpg", ".jpeg"]),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", [".png"]),
    (b"GIF87a", "GIF Image", [".gif"]),
    (b"GIF89a", "GIF Image", [".gif"]),
    (b"Rar!\x1a\x07", "RAR Archive", [".rar"]),
    (b"\x1f\x8b", "GZIP Archive", [".gz", ".tgz"]),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", [".7z"]),
]

IOC_PATTERNS = {
    "URL": re.compile(r"https?://[^\s\"'<>]{4,}", re.I),
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "Email": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "Domain": re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|top|xyz|onion)\b", re.I),
    "Windows Path": re.compile(r"\b[A-Za-z]:\\(?:[^\\\r\n]+\\)*[^\\\r\n]*"),
    "Registry Key": re.compile(r"\bHKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)\\[^\r\n]+", re.I),
}

SUSPICIOUS_PATTERNS = {
    "Command Execution": re.compile(
        r"(powershell(?:\.exe)?|cmd\.exe|pwsh(?:\.exe)?|/bin/(?:ba)?sh|"
        r"certutil|regsvr32|rundll32|mshta|wscript|cscript|schtasks|wmic|"
        r"bitsadmin|curl\s|wget\s)", re.I),
    "Persistence": re.compile(
        r"(CurrentVersion\\Run|RunOnce|Startup|schtasks|CreateService|"
        r"systemd|crontab|LaunchAgents|LaunchDaemons)", re.I),
    "Credential Access": re.compile(
        r"(password|credential|keylog|lsass|mimikatz|sam database|"
        r"browser cookie|seed phrase|wallet)", re.I),
    "Defense Evasion": re.compile(
        r"(disable.*defender|amsi|etw bypass|process hollowing|"
        r"reflective injection|unhook|obfuscat|base64)", re.I),
    "Malware Behavior": re.compile(
        r"(backdoor|ransom|exfiltrat|inject|payload|shellcode|dropper|"
        r"loader|beacon|reverse shell|c2server)", re.I),
}

MITRE_MAP = {
    "powershell": ("T1059.001", "PowerShell"),
    "cmd.exe": ("T1059.003", "Windows Command Shell"),
    "wscript": ("T1059.005", "Visual Basic"),
    "schtasks": ("T1053.005", "Scheduled Task/Job"),
    "CurrentVersion\\Run": ("T1060", "Registry Run Keys / Startup Folder"),
    "CreateService": ("T1543.003", "Windows Service"),
    "lsass": ("T1003.001", "LSASS Memory"),
    "keylog": ("T1056.001", "Keylogging"),
    "screenshot": ("T1113", "Screen Capture"),
    "clipboard": ("T1115", "Clipboard Data"),
    "process hollowing": ("T1055.012", "Process Hollowing"),
    "rundll32": ("T1218.011", "Rundll32"),
    "regsvr32": ("T1218.010", "Regsvr32"),
    "mshta": ("T1218.005", "Mshta"),
    "certutil": ("T1105", "Ingress Tool Transfer"),
    "curl ": ("T1105", "Ingress Tool Transfer"),
    "wget ": ("T1105", "Ingress Tool Transfer"),
}

SUSPICIOUS_IMPORTS = {
    "VirtualAlloc": ("Memory allocation", 1),
    "VirtualAllocEx": ("Remote-process memory allocation", 2),
    "WriteProcessMemory": ("Process memory modification", 3),
    "CreateRemoteThread": ("Remote thread execution", 3),
    "NtCreateThreadEx": ("Native remote thread execution", 3),
    "OpenProcess": ("Process access", 1),
    "ShellExecuteA": ("Execute file or URL", 1),
    "ShellExecuteW": ("Execute file or URL", 1),
    "WinExec": ("Command execution", 2),
    "URLDownloadToFileA": ("File download", 2),
    "URLDownloadToFileW": ("File download", 2),
    "InternetOpenUrlA": ("Network access", 1),
    "InternetOpenUrlW": ("Network access", 1),
    "HttpSendRequestA": ("HTTP communication", 1),
    "HttpSendRequestW": ("HTTP communication", 1),
    "RegSetValueExA": ("Registry modification", 1),
    "RegSetValueExW": ("Registry modification", 1),
    "CreateServiceA": ("Service creation", 2),
    "CreateServiceW": ("Service creation", 2),
    "IsDebuggerPresent": ("Anti-debugging", 1),
    "CheckRemoteDebuggerPresent": ("Anti-debugging", 1),
    "CryptEncrypt": ("Encryption", 1),
    "CryptDecrypt": ("Decryption", 1),
}

PACKER_MARKERS = {
    "UPX": [b"UPX0", b"UPX1", b"UPX!"],
    "ASPack": [b".aspack", b"ASPack"],
    "PECompact": [b"PEC2", b"PECompact"],
    "Themida": [b"Themida", b"WinLicense"],
    "VMProtect": [b"VMProtect", b".vmp0", b".vmp1"],
    "MPRESS": [b".MPRESS1", b".MPRESS2"],
    "Enigma": [b"Enigma protector"],
}


def fmt_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{size} B"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def strings(data: bytes, minimum: int = 5) -> list[str]:
    return [m.decode("ascii", errors="ignore")
            for m in re.findall(rb"[\x20-\x7e]{%d,}" % minimum, data)]


def identify(header: bytes) -> tuple[str, list[str]]:
    for magic, label, extensions in SIGNATURES:
        if header.startswith(magic):
            return label, extensions
    return "Unknown / Unrecognized Signature", []


def hashes(path: Path) -> dict[str, str]:
    values = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            for value in values.values():
                value.update(chunk)
    return {name: value.hexdigest() for name, value in values.items()}


def extract_iocs(data: bytes) -> dict[str, list[str]]:
    text = "\n".join(strings(data, 4))
    output: dict[str, list[str]] = {}
    for name, pattern in IOC_PATTERNS.items():
        hits = sorted(set(match.group(0)[:250] for match in pattern.finditer(text)))
        if name == "IPv4":
            hits = [ip for ip in hits if all(0 <= int(part) <= 255 for part in ip.split("."))]
        if hits:
            output[name] = hits[:50]
    return output


def suspicious_strings(data: bytes) -> dict[str, list[str]]:
    text_strings = strings(data)
    findings: dict[str, list[str]] = {}
    for category, pattern in SUSPICIOUS_PATTERNS.items():
        hits = []
        for item in text_strings:
            if pattern.search(item):
                cleaned = item.strip()[:200]
                if cleaned not in hits:
                    hits.append(cleaned)
            if len(hits) >= 25:
                break
        if hits:
            findings[category] = hits
    return findings


def map_mitre(data: bytes, imports: list[dict[str, str]]) -> list[dict[str, str]]:
    text = data.decode("latin-1", errors="ignore")
    import_names = " ".join(item["function"] for item in imports)
    searchable = text + " " + import_names
    mapped: dict[str, dict[str, str]] = {}
    for marker, (technique, name) in MITRE_MAP.items():
        if marker.lower() in searchable.lower():
            mapped[technique] = {
                "technique_id": technique,
                "technique_name": name,
                "evidence": marker,
            }
    return list(mapped.values())


def run_yara(path: Path, rules_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"available": False, "matches": [], "errors": []}
    try:
        import yara  # type: ignore
    except ImportError:
        result["errors"].append("yara-python is not installed.")
        return result

    result["available"] = True
    rule_files = sorted(list(rules_dir.glob("*.yar")) + list(rules_dir.glob("*.yara")))
    if not rule_files:
        result["errors"].append("No YARA rule files were found.")
        return result

    for rule_file in rule_files:
        try:
            compiled = yara.compile(filepath=str(rule_file))
            for match in compiled.match(str(path), timeout=30):
                result["matches"].append({
                    "rule": match.rule,
                    "namespace": match.namespace,
                    "tags": list(match.tags),
                    "meta": dict(match.meta),
                    "source": rule_file.name,
                })
        except Exception as error:
            result["errors"].append(f"{rule_file.name}: {error}")
    return result


def vt_lookup(sha256: str, api_key: str) -> dict[str, Any]:
    result: dict[str, Any] = {"enabled": bool(api_key), "found": False}
    if not api_key:
        result["message"] = "No VirusTotal API key configured."
        return result

    request = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": api_key, "accept": "application/json",
                 "User-Agent": "ByteScope-Ultimate/5.0"},
    )
    try:
        with urllib.request.urlopen(
            request, timeout=20, context=ssl.create_default_context()
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        result.update({
            "found": True,
            "reputation": attributes.get("reputation"),
            "meaningful_name": attributes.get("meaningful_name"),
            "type_description": attributes.get("type_description"),
            "last_analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless": stats.get("harmless", 0),
            "popular_threat_name": (
                attributes.get("popular_threat_classification", {}) or {}
            ).get("suggested_threat_label"),
        })
    except urllib.error.HTTPError as error:
        if error.code == 404:
            result["message"] = "Hash not found in VirusTotal."
        elif error.code == 401:
            result["message"] = "VirusTotal API key was rejected."
        elif error.code == 429:
            result["message"] = "VirusTotal API rate limit reached."
        else:
            result["message"] = f"VirusTotal HTTP error {error.code}."
    except Exception as error:
        result["message"] = f"VirusTotal lookup failed: {error}"
    return result


def verify_windows_signature(path: Path) -> dict[str, Any]:
    output = {"available": False, "signed": False, "verified": False,
              "tool": None, "details": "Verification tool not installed."}
    tool = shutil.which("osslsigncode")
    if not tool:
        return output
    output["available"] = True
    output["tool"] = "osslsigncode"
    try:
        completed = subprocess.run(
            [tool, "verify", "-in", str(path)],
            capture_output=True, text=True, timeout=20, check=False,
        )
        combined = (completed.stdout + "\n" + completed.stderr).strip()
        output["signed"] = "Signature Index" in combined or "Signer certificate" in combined
        output["verified"] = completed.returncode == 0
        output["details"] = combined[-3000:] if combined else "No verification details."
    except Exception as error:
        output["details"] = str(error)
    return output


def pe_analysis(path: Path, data: bytes) -> dict[str, Any] | None:
    if not data.startswith(b"MZ"):
        return None
    try:
        import pefile  # type: ignore
    except ImportError:
        return {"available": False, "error": "pefile is not installed.",
                "imports": [], "sections": [], "packer_matches": []}

    try:
        pe = pefile.PE(str(path), fast_load=False)
        imports = []
        suspicious_imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for library in pe.DIRECTORY_ENTRY_IMPORT:
                dll = library.dll.decode(errors="replace")
                for imported in library.imports:
                    function = (
                        imported.name.decode(errors="replace")
                        if imported.name else f"Ordinal_{imported.ordinal}"
                    )
                    record = {"library": dll, "function": function}
                    imports.append(record)
                    if function in SUSPICIOUS_IMPORTS:
                        reason, weight = SUSPICIOUS_IMPORTS[function]
                        suspicious_imports.append({
                            **record, "reason": reason, "weight": weight
                        })

        sections = []
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode(errors="replace")
            value = float(section.get_entropy())
            sections.append({
                "name": name,
                "virtual_size": int(section.Misc_VirtualSize),
                "raw_size": int(section.SizeOfRawData),
                "entropy": round(value, 4),
                "suspicious": value > 7.2 or name.lower() in {
                    ".upx0", ".upx1", ".aspack", ".vmp0", ".vmp1"
                },
            })

        packers = []
        for packer, markers in PACKER_MARKERS.items():
            if any(marker.lower() in data.lower() for marker in markers):
                packers.append(packer)

        return {
            "available": True,
            "machine": hex(pe.FILE_HEADER.Machine),
            "timestamp_utc": datetime.fromtimestamp(
                pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc
            ).isoformat(timespec="seconds") if pe.FILE_HEADER.TimeDateStamp else "Not available",
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
            "imports": imports[:1500],
            "suspicious_imports": suspicious_imports,
            "sections": sections,
            "packer_matches": packers,
        }
    except Exception as error:
        return {"available": True, "error": str(error),
                "imports": [], "sections": [], "packer_matches": []}


def archive_analysis(path: Path) -> dict[str, Any] | None:
    if not zipfile.is_zipfile(path):
        return None
    output = {"members": [], "detections": [], "total_scanned": 0,
              "encrypted": 0, "skipped": 0}
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist()[:300]:
            if info.is_dir():
                continue
            record = {
                "name": info.filename,
                "compressed_size": info.compress_size,
                "size": info.file_size,
                "status": "Scanned",
            }
            if info.flag_bits & 1:
                record["status"] = "Encrypted"
                output["encrypted"] += 1
                output["members"].append(record)
                continue
            if info.file_size > ARCHIVE_MEMBER_LIMIT or (
                output["total_scanned"] + info.file_size > ARCHIVE_TOTAL_LIMIT
            ):
                record["status"] = "Skipped by safety limit"
                output["skipped"] += 1
                output["members"].append(record)
                continue
            try:
                with archive.open(info) as stream:
                    member_data = stream.read(ARCHIVE_MEMBER_LIMIT + 1)
                output["total_scanned"] += len(member_data)
                record["entropy"] = round(entropy(member_data), 4)
                record["type"] = identify(member_data[:64])[0]
                if EICAR_MARKER in member_data:
                    record["status"] = "EICAR test marker detected"
                    output["detections"].append({
                        "member": info.filename,
                        "type": "Known EICAR Test Signature",
                    })
            except Exception as error:
                record["status"] = f"Unreadable: {error}"
            output["members"].append(record)
    return output


def analyze(path: Path, api_key: str = "", rules_dir: Path | None = None) -> dict[str, Any]:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError("Selected file does not exist.")
    stat = path.stat()
    if stat.st_size > MAX_FILE_SIZE:
        raise ValueError(f"File is larger than {fmt_size(MAX_FILE_SIZE)}.")

    file_hashes = hashes(path)
    with path.open("rb") as stream:
        header = stream.read(64)
        stream.seek(0)
        data = stream.read(min(stat.st_size, SCAN_LIMIT))

    detected_type, expected_extensions = identify(header)
    extension = path.suffix.lower()
    mismatch = bool(expected_extensions) and extension not in expected_extensions
    file_entropy = entropy(data)
    iocs = extract_iocs(data)
    suspicious = suspicious_strings(data)
    pe = pe_analysis(path, data)
    archive = archive_analysis(path)
    signature = verify_windows_signature(path) if data.startswith(b"MZ") else None
    yara_result = run_yara(path, rules_dir) if rules_dir else {
        "available": False, "matches": [], "errors": ["Rules directory not configured."]
    }
    vt = vt_lookup(file_hashes["sha256"], api_key)

    imports = pe.get("imports", []) if pe else []
    mitre = map_mitre(data, imports)

    score = 0
    reasons = []
    known_test = EICAR_MARKER in data or bool(archive and archive["detections"])

    if known_test:
        score = 10
        reasons.append("Official EICAR test marker detected")

    if yara_result["matches"]:
        score += min(4, len(yara_result["matches"]) * 2)
        reasons.append(f'{len(yara_result["matches"])} YARA rule match(es)')

    if vt.get("found") and (vt.get("malicious", 0) or vt.get("suspicious", 0)):
        vt_hits = int(vt.get("malicious", 0)) + int(vt.get("suspicious", 0))
        score += 5 if vt_hits >= 5 else 3
        reasons.append(f"VirusTotal reports {vt_hits} malicious/suspicious engines")

    if mismatch:
        score += 2
        reasons.append("Extension does not match file signature")

    if file_entropy > 7.4:
        score += 2
        reasons.append("Very high file entropy")
    elif file_entropy > 7.0:
        score += 1
        reasons.append("High file entropy")

    if suspicious:
        score += min(3, len(suspicious))
        reasons.append(f"{len(suspicious)} suspicious behavior category/categories")

    if pe:
        suspicious_imports = pe.get("suspicious_imports", [])
        if suspicious_imports:
            import_weight = sum(item["weight"] for item in suspicious_imports)
            score += min(4, max(1, import_weight // 3))
            reasons.append(f"{len(suspicious_imports)} suspicious PE import(s)")
        suspicious_sections = [s for s in pe.get("sections", []) if s.get("suspicious")]
        if suspicious_sections:
            score += 2
            reasons.append(f"{len(suspicious_sections)} suspicious PE section(s)")
        if pe.get("packer_matches"):
            score += 2
            reasons.append("Packer/protector marker detected: " + ", ".join(pe["packer_matches"]))
        if signature and signature.get("available") and not signature.get("verified"):
            score += 1
            reasons.append("PE digital signature is absent or could not be verified")

    if archive and archive.get("encrypted"):
        score += 1
        reasons.append(f'{archive["encrypted"]} encrypted archive member(s)')

    score = min(10, score)
    if known_test:
        verdict = "TEST SIGNATURE DETECTED"
        detail = "The official harmless EICAR anti-malware test marker was detected."
        level = "high"
    elif vt.get("found") and int(vt.get("malicious", 0)) >= 5:
        verdict = "KNOWN MALICIOUS / HIGH CONFIDENCE"
        detail = "Threat-intelligence engines report the hash as malicious."
        level = "high"
    elif score >= 7:
        verdict = "HIGH RISK"
        detail = "Multiple strong static indicators require expert investigation."
        level = "high"
    elif score >= 4:
        verdict = "MEDIUM RISK"
        detail = "Suspicious indicators were found; manual review is recommended."
        level = "medium"
    else:
        verdict = "LOW RISK"
        detail = "No strong indicators were found by the configured static checks."
        level = "low"

    return {
        "tool": "ByteScope Ultimate",
        "version": VERSION,
        "author": "Faiz Ali",
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "file": {
            "name": path.name, "path": str(path), "size": stat.st_size,
            "size_human": fmt_size(stat.st_size), "extension": extension or "(none)",
            "detected_type": detected_type, "extension_mismatch": mismatch,
        },
        "hashes": file_hashes,
        "entropy": {"value": round(file_entropy, 4), "maximum": 8.0},
        "iocs": iocs,
        "suspicious_findings": suspicious,
        "yara": yara_result,
        "virustotal": vt,
        "mitre_attack": mitre,
        "pe_analysis": pe,
        "digital_signature": signature,
        "archive_analysis": archive,
        "risk": {
            "score": score, "maximum": 10, "verdict": verdict,
            "detail": detail, "level": level,
            "reasons": list(dict.fromkeys(reasons)) or ["No strong indicators identified"],
            "disclaimer": (
                "No static tool can accurately classify every file. Results must be "
                "validated with multiple engines, sandboxing, reverse engineering, "
                "and case context. Files are never executed by ByteScope."
            ),
        },
    }
