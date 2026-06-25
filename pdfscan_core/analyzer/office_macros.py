import re
import logging

logger = logging.getLogger(__name__)

# List of triggers that execute code immediately on document open
AUTO_EXEC_TRIGGERS = [
    "AutoOpen",
    "Auto_Open",
    "Workbook_Open",
    "Document_Open",
    "DocumentBeforeClose",
    "Workbook_BeforeClose"
]

# Suspicious YARA-style signature patterns
SUSPICIOUS_SIGNATURES = [
    "powershell -enc",
    "FromBase64String",
    "WScript.Shell",
    "CreateObject",
    "Shell.Application",
    "cmd.exe",
    "AutoOpen",
    "Auto_Open",
    "Workbook_Open",
    "Document_Open"
]

def extract_strings_from_binary(data: bytes, max_bytes: int = 10 * 1024 * 1024) -> tuple[list[str], bool]:
    """
    Extracts printable ASCII and UTF-16LE strings (length >= 4) from binary payloads.
    Protects memory by truncating data if it exceeds max_bytes.
    
    Args:
        data: The binary content bytes.
        max_bytes: Maximum size of strings data to process.
        
    Returns:
        A tuple of (extracted_strings_list, was_truncated_bool).
    """
    truncated = False
    if len(data) > max_bytes:
        data = data[:max_bytes]
        truncated = True

    # Matches printable ASCII characters of length >= 4
    ascii_pattern = re.compile(b"[a-zA-Z0-9.\\-_~:/?#[\\]@!$&'()*+,;= ]{4,}")
    # Matches printable UTF-16LE characters of length >= 4
    unicode_pattern = re.compile(b"(?:[a-zA-Z0-9.\\-_~:/?#[\\]@!$&'()*+,;= ]\x00){4,}")

    results = []

    for m in ascii_pattern.finditer(data):
        try:
            results.append(m.group(0).decode("ascii").strip())
        except Exception:
            pass

    for m in unicode_pattern.finditer(data):
        try:
            results.append(m.group(0).decode("utf-16le").strip())
        except Exception:
            pass

    return list(set(results)), truncated

def scan_vba_project(zip_file, max_string_bytes: int = 10 * 1024 * 1024) -> dict:
    """
    Finds vbaProject.bin in the archive list, harvests Unicode/ASCII strings,
    and runs signatures and execution trigger searches.
    
    Args:
        zip_file: An opened zipfile.ZipFile object.
        max_string_bytes: Limit for string extraction bytes.
        
    Returns:
        A findings dictionary mapping macros_present, vba_strings, auto_execution_triggers, etc.
    """
    result = {
        "macros_present": False,
        "vba_strings": [],
        "auto_execution_triggers": [],
        "signature_matches": [],
        "string_truncated": False
    }

    # Locate macro database file in zip list
    vba_path = None
    for name in zip_file.namelist():
        if name.endswith("vbaProject.bin"):
            vba_path = name
            break

    if vba_path:
        result["macros_present"] = True
        try:
            vba_data = zip_file.read(vba_path)
            strings, truncated = extract_strings_from_binary(vba_data, max_string_bytes)
            result["vba_strings"] = strings
            result["string_truncated"] = truncated

            combined_text = " ".join(strings)

            # Look for auto execution keywords
            for trigger in AUTO_EXEC_TRIGGERS:
                if re.search(r"\b" + re.escape(trigger) + r"\b", combined_text, re.IGNORECASE):
                    result["auto_execution_triggers"].append(trigger)

            # Look for suspicious strings matching signature rules
            for sig in SUSPICIOUS_SIGNATURES:
                if sig.lower() in combined_text.lower():
                    result["signature_matches"].append(sig)

        except Exception as e:
            logger.warning("Failed to extract strings from vbaProject.bin: %s", e)

    return result
