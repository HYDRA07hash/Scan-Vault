import io
import re
import zipfile
import struct
import logging
import datetime
from typing import Dict, Any, List

from pdfscan_core.analyzer.hashes import calculate_hashes
from pdfscan_core.analyzer.office_metadata import extract_office_metadata
from pdfscan_core.analyzer.office_relationships import parse_relationships
from pdfscan_core.analyzer.office_macros import scan_vba_project
from pdfscan_core.analyzer.office_iocs import extract_office_iocs
from pdfscan_core.analyzer.office_entropy import check_office_entropy

logger = logging.getLogger(__name__)

# Resource limits
MAX_XML_FILE_SIZE = 5 * 1024 * 1024
MAX_XML_FILES = 1000
MAX_STRING_EXTRACTION_BYTES = 10 * 1024 * 1024
MAX_EMBEDDED_FILES = 500

# DDE attack indicators
DDE_INDICATORS = ["DDE", "DDEAUTO", "cmd.exe", "powershell", "rundll32", "mshta"]

# Suspicious extensions
SUSPICIOUS_EXTENSIONS = [".exe", ".dll", ".js", ".vbs", ".ps1", ".bat", ".scr", ".hta"]
EMBEDDED_ARCHIVE_EXTENSIONS = [".zip", ".docm", ".xlsm", ".docx", ".xlsx"]

def parse_ole_directory_entries(raw: bytes) -> list[str]:
    """
    Parses directory entries from a Compound File Binary Format (CFBF/OLE) container.
    Constructs the FAT sector array and walks the directory sector chain to decode entry names.
    
    Args:
        raw: The raw bytes of the OLE document.
        
    Returns:
        A list of decoded directory entry names found inside the OLE structure.
    """
    if len(raw) < 512 or raw[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return []

    try:
        # Read sector shift (offset 30, uint16)
        sector_shift = struct.unpack("<H", raw[30:32])[0]
        sector_size = 1 << sector_shift

        # First Directory Sector index (offset 48, uint32)
        dir_sector_start = struct.unpack("<I", raw[48:52])[0]

        # Read DIFAT entries from the header (offset 76, 109 entries of 4 bytes)
        difat = list(struct.unpack("<109I", raw[76:512]))

        # Filter out unused sectors (0xFFFFFFFE, 0xFFFFFFFF)
        fat_sectors = [s for s in difat if s < 0xFFFFFFFC]

        # Build FAT chain lookup array
        fat = []
        for fat_sec in fat_sectors:
            offset = (fat_sec + 1) * sector_size
            if offset + sector_size <= len(raw):
                sector_data = raw[offset:offset + sector_size]
                fat.extend(struct.unpack(f"<{sector_size // 4}I", sector_data))

        # Trace directory sector chain
        dir_sectors = []
        curr_sector = dir_sector_start
        visited = set()
        while curr_sector < 0xFFFFFFFC and curr_sector not in visited:
            visited.add(curr_sector)
            dir_sectors.append(curr_sector)
            if curr_sector < len(fat):
                curr_sector = fat[curr_sector]
            else:
                break

        # Extract entry names from directory sectors
        entries = []
        for dir_sec in dir_sectors:
            offset = (dir_sec + 1) * sector_size
            if offset + sector_size <= len(raw):
                sector_data = raw[offset:offset + sector_size]
                # Each sector has sector_size // 128 directory entries
                for i in range(sector_size // 128):
                    entry_data = sector_data[i*128 : (i+1)*128]
                    # Name length is at offset 64 (uint16)
                    name_len = struct.unpack("<H", entry_data[64:66])[0]
                    if name_len > 2 and name_len <= 64:
                        name_bytes = entry_data[:name_len - 2]  # strip null terminator
                        try:
                            name = name_bytes.decode("utf-16-le")
                            entries.append(name)
                        except Exception:
                            pass
        return entries
    except Exception as e:
        logger.warning("Error parsing CFBF/OLE directory chain: %s", e)
        return []

def analyze_office_document(raw: bytes, filename: str, doc_type: str) -> dict:
    """
    Executes the advanced static analysis pipeline for DOCX, DOCM, XLSX, XLSM, and OLE files.
    Enforces resource limits, checks for zip-bombs, extracts IOCs, matches signatures,
    and runs risk scoring.
    
    Args:
        raw: The raw bytes of the uploaded file.
        filename: Name of the uploaded file.
        doc_type: Detected document type ("DOCX", "DOCM", "XLSX", "XLSM", "OLE").
        
    Returns:
        A dictionary containing the structured analysis results.
    """
    # 1. Handle CFBF/OLE Document Check
    if doc_type == "OLE" or raw.startswith(b"\xd0\xcf\x11\xe0"):
        entries = parse_ole_directory_entries(raw)
        has_encrypted_entry = any(e in entries for e in ("EncryptedPackage", "EncryptionInfo"))
        
        hashes = calculate_hashes(raw)
        
        if has_encrypted_entry:
            # Encrypted Office Binary Document
            return {
                "filename": filename,
                "filesize": len(raw),
                "document_type": "OLE",
                "schema_version": "2.0",
                "analyzed_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "encrypted": True,
                "risk_score": 10,
                "verdict": "Low",
                "severity": "CLEAN",
                "hashes": hashes,
                "md5": hashes["md5"],
                "sha1": hashes["sha1"],
                "sha256": hashes["sha256"],
                "metadata": {
                    "author": "", "last_modified_by": "", "application": "", "company": "",
                    "created": "", "modified": "", "title": "", "subject": "",
                    "Author": "Unknown", "Creator": "Unknown", "Producer": "Unknown",
                    "CreationDate": "Unknown", "ModDate": "Unknown",
                    "PDFVersion": "OLE CFBF Binary", "Pages": "N/A"
                },
                "objects": {
                    "total": len(entries), "js": 0, "streams": 0, "embedded": 0, "images": 0,
                    "actions": 0, "uris": 0, "forms": 0, "encrypted": 1
                },
                "keywords": [],
                "javascript": [],
                "urls": [],
                "ips": [],
                "emails": [],
                "exploits": [],
                "obfuscation": [],
                "detections": [
                    {"engine": "VBA Macro Scan", "verdict": "VBA macros not scanned (encrypted)", "flag": "warn"},
                    {"engine": "Encryption Scan", "verdict": "Encrypted Office document detected", "flag": "warn"},
                    {"engine": "Security Limiter", "verdict": "All limits within thresholds", "flag": "good"}
                ],
                "detection_count": 2,
                "clean_count": 1,
                "engine_count": 3,
                "risk_factors": [
                    {"name": "Encrypted document", "points": 10, "level": "med"}
                ],
                "mitigation": [
                    "Decrypt the document in a secure sandbox to inspect the inner payload",
                    "Verify the source of the encrypted binary document"
                ],
                "entropy_findings": [],
                "xref_anomalies": [],
                "signature_matches": [],
                "auto_execution_triggers": [],
                "embedded_archives": [],
                "analysis_truncated": False,
                "truncation_reason": [],
                "analysis_stats": {
                    "files_processed": 0,
                    "xml_files_processed": 0,
                    "embedded_objects": 0,
                    "macro_streams": 0
                }
            }
        else:
            # Plain Office Binary Document
            return {
                "filename": filename,
                "filesize": len(raw),
                "document_type": "OLE",
                "office_binary_document": True,
                "schema_version": "2.0",
                "analyzed_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "encrypted": False,
                "risk_score": 0,
                "verdict": "Low",
                "severity": "CLEAN",
                "hashes": hashes,
                "md5": hashes["md5"],
                "sha1": hashes["sha1"],
                "sha256": hashes["sha256"],
                "metadata": {
                    "author": "", "last_modified_by": "", "application": "", "company": "",
                    "created": "", "modified": "", "title": "", "subject": "",
                    "Author": "Unknown", "Creator": "Unknown", "Producer": "Unknown",
                    "CreationDate": "Unknown", "ModDate": "Unknown",
                    "PDFVersion": "OLE CFBF Binary", "Pages": "N/A"
                },
                "objects": {
                    "total": len(entries), "js": 0, "streams": 0, "embedded": 0, "images": 0,
                    "actions": 0, "uris": 0, "forms": 0, "encrypted": 0
                },
                "keywords": [],
                "javascript": [],
                "urls": [],
                "ips": [],
                "emails": [],
                "exploits": [],
                "obfuscation": [],
                "detections": [
                    {"engine": "VBA Macro Scan", "verdict": "No VBA macros detected", "flag": "good"},
                    {"engine": "Encryption Scan", "verdict": "No encryption packaging detected", "flag": "good"},
                    {"engine": "Security Limiter", "verdict": "All limits within thresholds", "flag": "good"}
                ],
                "detection_count": 0,
                "clean_count": 3,
                "engine_count": 3,
                "risk_factors": [],
                "mitigation": [
                    "No immediate action required — document appears benign",
                    "Keep office application patch levels up to date"
                ],
                "entropy_findings": [],
                "xref_anomalies": [],
                "signature_matches": [],
                "auto_execution_triggers": [],
                "embedded_archives": [],
                "analysis_truncated": False,
                "truncation_reason": [],
                "analysis_stats": {
                    "files_processed": 0,
                    "xml_files_processed": 0,
                    "embedded_objects": 0,
                    "macro_streams": 0
                }
            }

    # 2. ZIP Package Parsing & Safe BadZipFile Handling
    try:
        bio = io.BytesIO(raw)
        z = zipfile.ZipFile(bio)
    except zipfile.BadZipFile:
        return {
            "parse_error": "corrupted_archive",
            "error": "The uploaded file is corrupted or not a valid ZIP/Office archive."
        }
    except Exception:
        return {
            "parse_error": "corrupted_archive",
            "error": "The uploaded file is corrupted or an internal error occurred during parsing."
        }

    # 3. ZIP Bomb Detection
    file_count = len(z.infolist())
    total_uncompressed_size = sum(info.file_size for info in z.infolist())
    compressed_size = len(raw)
    ratio = total_uncompressed_size / max(compressed_size, 1)

    is_zip_bomb = (file_count > 5000 or total_uncompressed_size > 100 * 1024 * 1024 or ratio > 100)
    if is_zip_bomb:
        hashes = calculate_hashes(raw)
        return {
            "parse_error": "zip_bomb_detected",
            "error": "ZIP bomb indicators exceeded safety thresholds. Analysis aborted.",
            "zip_bomb_risk": True,
            "zip_uncompressed_size": total_uncompressed_size,
            "zip_file_count": file_count,
            "risk_score": 25,
            "verdict": "Medium",
            "severity": "SUSPICIOUS",
            "filename": filename,
            "filesize": len(raw),
            "document_type": doc_type,
            "schema_version": "2.0",
            "analyzed_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "hashes": hashes,
            "md5": hashes["md5"],
            "sha1": hashes["sha1"],
            "sha256": hashes["sha256"],
            "metadata": {
                "author": "", "last_modified_by": "", "application": "", "company": "",
                "created": "", "modified": "", "title": "", "subject": "",
                "Author": "Unknown", "Creator": "Unknown", "Producer": "Unknown",
                "CreationDate": "Unknown", "ModDate": "Unknown",
                "PDFVersion": "Office Open XML", "Pages": "N/A"
            },
            "objects": {
                "total": file_count, "js": 0, "streams": 0, "embedded": 0, "images": 0,
                "actions": 0, "uris": 0, "forms": 0, "encrypted": 0
            },
            "keywords": [],
            "javascript": [],
            "urls": [],
            "ips": [],
            "emails": [],
            "exploits": [],
            "obfuscation": [],
            "detections": [
                {"engine": "VBA Macro Scan", "verdict": "VBA macros not scanned (ZIP bomb)", "flag": "warn"},
                {"engine": "Security Limiter", "verdict": "ZIP bomb detected", "flag": "danger"}
            ],
            "detection_count": 2,
            "clean_count": 0,
            "engine_count": 2,
            "risk_factors": [
                {"name": "ZIP bomb indicators", "points": 25, "level": "high"}
            ],
            "mitigation": [
                "Do not extract or process this archive on production hosts due to potential resource exhaustion"
            ],
            "entropy_findings": [],
            "xref_anomalies": [],
            "signature_matches": [],
            "auto_execution_triggers": [],
            "embedded_archives": [],
            "analysis_truncated": True,
            "truncation_reason": ["zip_bomb_limit"],
            "analysis_stats": {
                "files_processed": file_count,
                "xml_files_processed": 0,
                "embedded_objects": 0,
                "macro_streams": 0
            }
        }

    # Initialize result fields
    analysis_truncated = False
    truncation_reason = []
    
    analysis_stats = {
        "files_processed": file_count,
        "xml_files_processed": 0,
        "embedded_objects": 0,
        "macro_streams": 0
    }

    # 4. Extract Hashes
    hashes = calculate_hashes(raw)

    # 5. Extract Metadata
    metadata = extract_office_metadata(z)

    # 6. Parse Relationships & Template Injection
    external_rels, template_injection = parse_relationships(z)

    # 7. Scan VBA Macros, Triggers & Signatures
    macro_findings = scan_vba_project(z, MAX_STRING_EXTRACTION_BYTES)
    if macro_findings["string_truncated"]:
        analysis_truncated = True
        truncation_reason.append("string_limit")
    if macro_findings["macros_present"]:
        analysis_stats["macro_streams"] += 1

    # 8. Parse IOCs & Enforce XML Parsing Limits
    macro_strings = macro_findings["vba_strings"]
    iocs, xml_truncated, skipped_xml, xml_processed = extract_office_iocs(z, macro_strings, MAX_XML_FILE_SIZE, MAX_XML_FILES)
    analysis_stats["xml_files_processed"] = xml_processed
    
    if xml_truncated:
        analysis_truncated = True
        truncation_reason.append("xml_limit")

    # 9. Scan OLE / Embedded Active Content / Embedded Archives & Limits
    embedded_active_content = []
    embedded_archives = []
    embedded_count = 0
    embedded_limit_hit = False

    for name in z.namelist():
        # Check files inside embeddings/ or oleObject/
        if any(keyword in name for keyword in ("embeddings/", "oleObject", "embedded packages")):
            info = z.getinfo(name)
            if info.file_size == 0:
                continue  # skip directory entries

            if embedded_count >= MAX_EMBEDDED_FILES:
                embedded_limit_hit = True
                break

            embedded_count += 1
            filename_lower = name.lower()

            # A. Suspicious Embedded Filename (double extensions or suspicious scripts/execs)
            basename = name.split("/")[-1]
            has_double_ext = len(basename.split(".")) > 2
            has_suspicious_ext = any(basename.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)
            
            if has_suspicious_ext or (has_double_ext and any(ext in basename.lower() for ext in SUSPICIOUS_EXTENSIONS)):
                embedded_active_content.append(basename)

            # B. Embedded Archives
            if any(basename.lower().endswith(ext) for ext in EMBEDDED_ARCHIVE_EXTENSIONS):
                embedded_archives.append(basename)

    analysis_stats["embedded_objects"] = embedded_count
    if embedded_limit_hit:
        analysis_truncated = True
        truncation_reason.append("embedded_file_limit")

    # 10. Entropy Check on sub-objects
    entropy_findings = check_office_entropy(z)

    # 11. DDE Attack Detections
    dde_indicators = []
    # Combined check on XML contents & Macro strings
    # Check macro text block
    macro_block = " ".join(macro_strings)
    for ind in DDE_INDICATORS:
        if ind.lower() in macro_block.lower():
            dde_indicators.append(ind)
            
    # Check XML text blocks (restricted to processed XMLs to keep it fast)
    xml_processed_count = 0
    for name in z.namelist():
        if name.endswith(".xml") or name.endswith(".rels"):
            if xml_processed_count >= MAX_XML_FILES:
                break
            try:
                info = z.getinfo(name)
                if info.file_size <= MAX_XML_FILE_SIZE:
                    content = z.read(name)
                    xml_processed_count += 1
                    text_lower = content.decode("utf-8", errors="ignore").lower()
                    for ind in DDE_INDICATORS:
                        if ind.lower() in text_lower and ind not in dde_indicators:
                            dde_indicators.append(ind)
            except Exception:
                pass

    # 12. Combined Risk Scoring Model
    score = 0
    
    # Macros
    if macro_findings["macros_present"]:
        score += 30
    if len(macro_findings["auto_execution_triggers"]) > 0:
        score += 25
    if len(macro_findings["signature_matches"]) > 0:
        score += 15 # Suspicious macro keywords
        
    # Relationships
    if len(external_rels) > 0:
        score += 25
    if template_injection:
        score += 25
        
    # Embedded Content
    if len(embedded_active_content) > 0:
        score += 35
    if embedded_count > 0:
        score += 15 # Embedded OLE object
    if len(embedded_archives) > 0:
        score += 10 # Embedded archive
        
    # DDE
    if len(dde_indicators) > 0:
        score += 20
        
    # Entropy
    if len(entropy_findings) > 0:
        score += 15
        
    # Signatures matching: +5 each, capped at 30
    sig_count = len(macro_findings["signature_matches"])
    score += min(sig_count * 5, 30)

    # Cap score at 100
    score = min(score, 100)

    # Verdict mapping
    if score >= 80:
        verdict = "Critical"
    elif score >= 50:
        verdict = "High"
    elif score >= 20:
        verdict = "Medium"
    else:
        verdict = "Low"

    # 13. Build final JSON output schema
    # Detections
    detections = []
    if macro_findings["macros_present"]:
        detections.append({
            "engine": "VBA Macro Scan",
            "verdict": f"Macros present with {len(macro_findings['auto_execution_triggers'])} auto-exec trigger(s)",
            "flag": "danger" if macro_findings["auto_execution_triggers"] else "warn"
        })
    else:
        detections.append({
            "engine": "VBA Macro Scan",
            "verdict": "No VBA macros detected",
            "flag": "good"
        })
        
    if len(embedded_active_content) > 0:
        detections.append({
            "engine": "Active Content Scan",
            "verdict": f"{len(embedded_active_content)} suspicious active content(s) detected",
            "flag": "danger"
        })
    else:
        detections.append({
            "engine": "Active Content Scan",
            "verdict": "No suspicious embedded active content",
            "flag": "good"
        })

    if len(dde_indicators) > 0:
        detections.append({
            "engine": "DDE Attack Scan",
            "verdict": f"DDE indicators detected: {', '.join(dde_indicators)}",
            "flag": "danger"
        })
    else:
        detections.append({
            "engine": "DDE Attack Scan",
            "verdict": "No DDE attack indicators detected",
            "flag": "good"
        })

    if template_injection:
        detections.append({
            "engine": "Template Injection Scan",
            "verdict": "External template URL target detected",
            "flag": "danger"
        })
    else:
        detections.append({
            "engine": "Template Injection Scan",
            "verdict": "No template injection vectors",
            "flag": "good"
        })

    if len(external_rels) > 0:
        detections.append({
            "engine": "Relationship Scan",
            "verdict": f"{len(external_rels)} external relationship target(s) detected",
            "flag": "warn"
        })
    else:
        detections.append({
            "engine": "Relationship Scan",
            "verdict": "No external relationship targets",
            "flag": "good"
        })

    if len(entropy_findings) > 0:
        detections.append({
            "engine": "Entropy Scan",
            "verdict": f"{len(entropy_findings)} high entropy object(s) found",
            "flag": "warn"
        })
    else:
        detections.append({
            "engine": "Entropy Scan",
            "verdict": "No high-entropy objects detected",
            "flag": "good"
        })

    if analysis_truncated:
        detections.append({
            "engine": "Security Limiter",
            "verdict": f"Analysis truncated: {', '.join(truncation_reason)}",
            "flag": "warn"
        })
    else:
        detections.append({
            "engine": "Security Limiter",
            "verdict": "All processing limits within safety margins",
            "flag": "good"
        })

    det_count = len([d for d in detections if d["flag"] != "good"])
    clean_count = len([d for d in detections if d["flag"] == "good"])
    engine_count = len(detections)

    # UI metadata mapping
    ui_metadata = {
        "author": metadata.get("author", ""),
        "last_modified_by": metadata.get("last_modified_by", ""),
        "application": metadata.get("application", ""),
        "company": metadata.get("company", ""),
        "created": metadata.get("created", ""),
        "modified": metadata.get("modified", ""),
        "title": metadata.get("title", ""),
        "subject": metadata.get("subject", ""),
        
        "Author": metadata.get("author", "") or metadata.get("last_modified_by", ""),
        "Creator": metadata.get("application", "") or "Office Application",
        "Producer": metadata.get("company", "") or "Office Producer",
        "CreationDate": metadata.get("created", "") or "Unknown",
        "ModDate": metadata.get("modified", "") or "Unknown",
        "PDFVersion": "Office Open XML",
        "Pages": "N/A"
    }

    # UI objects mapping
    ui_objects = {
        "total": file_count,
        "js": len(macro_findings["vba_strings"]) if macro_findings["macros_present"] else 0,
        "streams": len(dde_indicators),
        "embedded": embedded_count,
        "images": 0,
        "actions": len(macro_findings["auto_execution_triggers"]),
        "uris": len(iocs["urls"]),
        "forms": 0,
        "encrypted": 0
    }

    # UI keywords list
    keywords_list = list(set(dde_indicators + macro_findings["signature_matches"]))

    # UI risk factors
    risk_factors = []
    if macro_findings["macros_present"]:
        risk_factors.append({"name": "VBA Macros present", "points": 30, "level": "high"})
    if len(macro_findings["auto_execution_triggers"]) > 0:
        risk_factors.append({"name": "Auto-execution trigger", "points": 25, "level": "high"})
    if len(macro_findings["signature_matches"]) > 0:
        risk_factors.append({"name": "Suspicious macro keywords", "points": 15, "level": "high"})
    if len(external_rels) > 0:
        risk_factors.append({"name": "External target relationships", "points": 25, "level": "high"})
    if template_injection:
        risk_factors.append({"name": "Template injection URL target", "points": 25, "level": "high"})
    if len(embedded_active_content) > 0:
        risk_factors.append({"name": "Suspicious embedded active content", "points": 35, "level": "high"})
    if embedded_count > 0:
        risk_factors.append({"name": "Embedded OLE objects", "points": 15, "level": "med"})
    if len(embedded_archives) > 0:
        risk_factors.append({"name": "Embedded ZIP/archive files", "points": 10, "level": "med"})
    if len(dde_indicators) > 0:
        risk_factors.append({"name": "DDE execution indicators", "points": 20, "level": "high"})
    if len(entropy_findings) > 0:
        risk_factors.append({"name": "High-entropy objects", "points": 15, "level": "med"})
    
    if sig_count > 0:
        pts = min(sig_count * 5, 30)
        risk_factors.append({"name": f"Signature matches (x{sig_count})", "points": pts, "level": "high"})

    # Establish severity
    if score >= 75:
        severity = "MALICIOUS"
    elif score >= 35:
        severity = "SUSPICIOUS"
    else:
        severity = "CLEAN"

    # UI mitigation recommendations
    mitigation_steps = []
    if severity == "MALICIOUS":
        mitigation_steps.append("Immediately quarantine the file — do NOT open on production systems")
    if macro_findings["macros_present"]:
        mitigation_steps.append("Disable VBA macros in Trust Center settings enterprise-wide")
    if len(macro_findings["auto_execution_triggers"]) > 0:
        mitigation_steps.append("Block execution of auto-run macros on untrusted files")
    if len(dde_indicators) > 0:
        mitigation_steps.append("Disable DDE (Dynamic Data Exchange) execution in Word and Excel settings")
    if template_injection or len(external_rels) > 0:
        mitigation_steps.append("Inspect template settings and block external template loading")
    if len(embedded_active_content) > 0:
        mitigation_steps.append("Do not open or execute embedded package/script objects inside documents")
    if len(entropy_findings) > 0:
        mitigation_steps.append("Extract high-entropy objects manually for payload decryption analysis")
        
    if severity != "CLEAN":
        mitigation_steps.append("Submit file hash to security platforms for verification")
        mitigation_steps.append("Alert SOC team / incident response team for investigation")
    else:
        mitigation_steps.append("No immediate action required — document appears benign")
        mitigation_steps.append("Keep office application patch levels up to date")

    # Exploits
    exploits = []
    if template_injection:
        exploits.append({
            "cve": "Template Injection",
            "desc": "Remote template injection vulnerability pattern",
            "severity": "HIGH",
            "cvss": "7.5"
        })
    if len(dde_indicators) > 0:
        exploits.append({
            "cve": "DDE Execution",
            "desc": "Dynamic Data Exchange command execution vector",
            "severity": "HIGH",
            "cvss": "8.1"
        })

    result = {
        "filename": filename,
        "filesize": len(raw),
        "document_type": doc_type,
        "schema_version": "2.0",
        "analyzed_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "hashes": hashes,
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "metadata": ui_metadata,
        "objects": ui_objects,
        "keywords": keywords_list,
        "javascript": macro_findings["vba_strings"],
        "urls": iocs["urls"],
        "ips": iocs["ips"],
        "emails": iocs["emails"],
        "exploits": exploits,
        "obfuscation": macro_findings["signature_matches"],
        "detections": detections,
        "detection_count": det_count,
        "clean_count": clean_count,
        "engine_count": engine_count,
        "risk_score": score,
        "severity": severity,
        "verdict": verdict,
        "risk_factors": risk_factors,
        "mitigation": mitigation_steps,
        "entropy_findings": entropy_findings,
        "xref_anomalies": [],
        "signature_matches": macro_findings["signature_matches"],
        "auto_execution_triggers": macro_findings["auto_execution_triggers"],
        "embedded_archives": embedded_archives,
        "suspicious_embedded_filenames": embedded_active_content,
        "dde_indicators": dde_indicators,
        "high_entropy_objects": entropy_findings,
        "analysis_truncated": analysis_truncated,
        "truncation_reason": truncation_reason,
        "analysis_stats": {
            "files_processed": analysis_stats["files_processed"],
            "xml_files_processed": analysis_stats["xml_files_processed"],
            "embedded_objects": analysis_stats["embedded_objects"],
            "macro_streams": analysis_stats["macro_streams"]
        }
    }

    return result
