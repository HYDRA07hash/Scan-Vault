import os
import io
import time
import zipfile
import datetime
import logging
from typing import Dict, Any

from pdfscan_core.analyzer.hashes import calculate_hashes
from pdfscan_core.analyzer.office import analyze_office_document
from pdfscan_core.analyzer.metadata import extract_metadata
from pdfscan_core.analyzer.objects import count_objects, extract_streams
from pdfscan_core.analyzer.entropy import calculate_stream_entropy
from pdfscan_core.analyzer.xref import check_xref_anomalies
from pdfscan_core.analyzer.iocs import extract_iocs
from pdfscan_core.analyzer.signatures import find_keywords, extract_javascript, check_exploits, check_obfuscation
from pdfscan_core.analyzer.scoring import run_engines, calculate_risk, build_mitigation

logger = logging.getLogger(__name__)

# Max internal analysis timeout
MAX_ANALYSIS_SECONDS = 10.0

def detect_document_type(raw: bytes) -> str:
    """
    Detects the document type based on magic bytes and internal zip listings.
    Supports PDF, DOCX, DOCM, XLSX, XLSM, OLE, and UNKNOWN.
    
    Args:
        raw: Raw bytes of the document.
        
    Returns:
        A string identifier of the document type.
    """
    if raw.startswith(b"%PDF"):
        return "PDF"
    elif raw.startswith(b"\xd0\xcf\x11\xe0"):
        return "OLE"
    elif raw.startswith(b"PK\x03\x04"):
        try:
            bio = io.BytesIO(raw)
            with zipfile.ZipFile(bio) as z:
                names = z.namelist()
                if "word/document.xml" in names:
                    if "word/vbaProject.bin" in names:
                        return "DOCM"
                    return "DOCX"
                elif "xl/workbook.xml" in names:
                    if "xl/vbaProject.bin" in names:
                        return "XLSM"
                    return "XLSX"
                return "UNKNOWN"
        except Exception:
            return "UNKNOWN"
    return "UNKNOWN"

def run_full_analysis(filepath: str, original_filename: str) -> dict:
    """
    Main orchestrator for the multi-document analysis engine.
    Applies the dispatcher pattern and wraps analysis in a 10-second runtime limit.
    """
    start_time = time.time()
    
    try:
        file_size = os.path.getsize(filepath)
    except Exception:
        file_size = 0

    try:
        with open(filepath, "rb") as f:
            raw = f.read()
    except Exception:
        return {"parse_error": "corrupted_archive"}

    # Compute hashes early for all formats
    hashes = calculate_hashes(raw)
    
    # Detect document type
    doc_type = detect_document_type(raw)
    
    # Reject unsupported document formats
    if doc_type == "UNKNOWN":
        return {
            "parse_error": "unsupported_document",
            "error": "Unsupported document format. Only PDF, DOCX, DOCM, XLSX, XLSM, and OLE/CFBF are supported.",
            "document_type": "UNKNOWN",
            "hashes": hashes,
            "md5": hashes["md5"],
            "sha1": hashes["sha1"],
            "sha256": hashes["sha256"]
        }

    # Dispatch to Office analyzer if appropriate
    if doc_type in ("DOCX", "DOCM", "XLSX", "XLSM", "OLE"):
        # Wrap Office analysis logic in try-except to prevent crashes
        try:
            # Check for OLE encryption without loading as zip
            if doc_type == "OLE":
                return analyze_office_document(raw, original_filename, "OLE")
            
            # Check elapsed time before starting zip analysis
            if time.time() - start_time > MAX_ANALYSIS_SECONDS:
                return {
                    "filename": original_filename,
                    "filesize": file_size,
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
                        "total": 0, "js": 0, "streams": 0, "embedded": 0, "images": 0,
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
                        {"engine": "VBA Macro Scan", "verdict": "VBA macros not scanned (timeout)", "flag": "warn"},
                        {"engine": "Security Limiter", "verdict": "Analysis truncated: timeout", "flag": "warn"}
                    ],
                    "detection_count": 2,
                    "clean_count": 0,
                    "engine_count": 2,
                    "analysis_truncated": True,
                    "truncation_reason": ["timeout"],
                    "risk_score": 0,
                    "severity": "CLEAN",
                    "verdict": "Low",
                    "risk_factors": [],
                    "mitigation": [
                        "Timeout reached during static analysis. The file might be extremely complex or malicious.",
                        "Verify document source and details manually."
                    ],
                    "entropy_findings": [],
                    "xref_anomalies": [],
                    "analysis_stats": {
                        "files_processed": 0,
                        "xml_files_processed": 0,
                        "embedded_objects": 0,
                        "macro_streams": 0
                    }
                }
            
            # Run office analysis
            result = analyze_office_document(raw, original_filename, doc_type)
            
            # Check if execution timed out during office analysis
            if time.time() - start_time > MAX_ANALYSIS_SECONDS:
                result["analysis_truncated"] = True
                if "timeout" not in result["truncation_reason"]:
                    result["truncation_reason"].append("timeout")
                    
            return result
        except zipfile.BadZipFile:
            return {
                "parse_error": "corrupted_archive",
                "error": "The uploaded file is corrupted or not a valid ZIP/Office archive."
            }
        except Exception as e:
            logger.exception("Office analysis crashed: %s", e)
            return {
                "parse_error": "corrupted_archive",
                "error": "The uploaded file is corrupted or an internal error occurred during parsing."
            }

    # 3. PDF Analysis (Legacy Pipeline)
    analysis_truncated = False
    truncation_reason = []
    
    # Initialize partial results placeholder
    metadata = {}
    objects = {"total": 0, "js": 0, "streams": 0, "embedded": 0, "images": 0, "actions": 0, "uris": 0, "forms": 0, "encrypted": 0}
    streams = []
    xref_anomalies = []
    keywords = []
    js_blocks = []
    urls = []
    ips = []
    emails = []
    exploits = []
    obfuscation = []
    entropy_findings = []
    
    # Sequential execution with timeout checking at each step
    try:
        # Step 1: Metadata
        if time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            metadata = extract_metadata(raw)
        else:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 2: Objects
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            objects = count_objects(raw)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 3: Stream extraction
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            streams = extract_streams(raw)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 4: Xref Table
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            xref_anomalies = check_xref_anomalies(raw)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 5: Keywords
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            keywords = find_keywords(raw)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 6: JS Blocks
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            js_blocks = extract_javascript(raw, streams)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 7: IOC Extraction
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            urls, ips, emails = extract_iocs(raw, streams)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 8: Exploit checking
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            exploits = check_exploits(raw, streams, js_blocks)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 9: Obfuscation checks
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            obfuscation = check_obfuscation(js_blocks, streams)
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

        # Step 10: Shannon Entropy
        if not analysis_truncated and time.time() - start_time <= MAX_ANALYSIS_SECONDS:
            for idx, stream in enumerate(streams):
                # Inner timeout check to prevent long loops
                if time.time() - start_time > MAX_ANALYSIS_SECONDS:
                    analysis_truncated = True
                    truncation_reason.append("timeout")
                    break
                ent = calculate_stream_entropy(stream)
                if ent > 7.0:
                    entropy_findings.append({
                        "stream_index": idx,
                        "entropy": round(ent, 4)
                    })
        elif not analysis_truncated:
            analysis_truncated = True
            truncation_reason.append("timeout")

    except Exception as e:
        logger.exception("Error during PDF pipeline execution: %s", e)
        # Continue and compile whatever partial data we harvested

    # Compile engine scores and risk
    detections = run_engines(
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        obfuscation=obfuscation,
        objects=objects,
        metadata=metadata,
        entropy_findings=entropy_findings,
        xref_anomalies=xref_anomalies
    )

    risk_score, severity, risk_factors = calculate_risk(
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        obfuscation=obfuscation,
        objects=objects,
        entropy_findings=entropy_findings
    )

    mitigation = build_mitigation(
        severity=severity,
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        entropy_findings=entropy_findings,
        xref_anomalies=xref_anomalies
    )

    det_count = len([d for d in detections if d["flag"] != "good"])
    clean_count = len([d for d in detections if d["flag"] == "good"])

    # Determine verdict using mapping
    if risk_score >= 80:
        verdict = "Critical"
    elif risk_score >= 50:
        verdict = "High"
    elif risk_score >= 20:
        verdict = "Medium"
    else:
        verdict = "Low"

    result = {
        "filename": original_filename,
        "filesize": file_size,
        "document_type": "PDF",
        "schema_version": "2.0",
        "analyzed_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "hashes": hashes,
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "metadata": metadata,
        "objects": objects,
        "keywords": keywords,
        "javascript": js_blocks,
        "urls": urls,
        "ips": ips,
        "emails": emails,
        "exploits": exploits,
        "obfuscation": obfuscation,
        "detections": detections,
        "detection_count": det_count,
        "clean_count": clean_count,
        "engine_count": len(detections),
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "risk_factors": risk_factors,
        "mitigation": mitigation,
        "entropy_findings": entropy_findings,
        "xref_anomalies": xref_anomalies,
        "analysis_truncated": analysis_truncated,
        "truncation_reason": truncation_reason,
        "analysis_stats": {
            "files_processed": 1,
            "xml_files_processed": 0,
            "embedded_objects": 0,
            "macro_streams": 0
        }
    }

    return result
