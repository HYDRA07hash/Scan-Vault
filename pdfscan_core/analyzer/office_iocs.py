import re
import logging
from pdfscan_core.analyzer.iocs import URL_PATTERN, IP_PATTERN, EMAIL_PATTERN

logger = logging.getLogger(__name__)

def extract_office_iocs(
    zip_file,
    macro_strings: list[str],
    max_xml_size: int = 5 * 1024 * 1024,
    max_xml_files: int = 1000
) -> tuple[dict, bool, list[str], int]:
    """
    Extracts Indicators of Compromise (IOCs) from all XML/relationship files
    inside the document ZIP container and from extracted macro strings.
    Enforces limits on XML file sizes and counts.
    
    Args:
        zip_file: An opened zipfile.ZipFile object.
        macro_strings: List of harvested macro string constants.
        max_xml_size: Size limit for single XML file in bytes.
        max_xml_files: File count limit for XML parsing.
        
    Returns:
        A tuple of (iocs_dict, count_limit_truncated_bool, skipped_xml_filenames_list, xml_files_processed_count).
    """
    urls = []
    ips = []
    emails = []
    skipped_xml_files = []
    xml_truncated = False
    xml_files_processed = 0

    # Harvest list of XML and relationship files
    xml_names = [name for name in zip_file.namelist() if name.endswith(".xml") or name.endswith(".rels")]

    for name in xml_names:
        # Enforce XML file count threshold
        if xml_files_processed >= max_xml_files:
            xml_truncated = True
            break

        try:
            info = zip_file.getinfo(name)
            # Enforce XML file size threshold
            if info.file_size > max_xml_size:
                skipped_xml_files.append(name)
                continue

            content = zip_file.read(name)
            xml_files_processed += 1

            # Decode XML cleanly
            text = content.decode("utf-8", errors="ignore")

            # Extract URLs, IPs, emails from XML content
            urls.extend(URL_PATTERN.findall(text))
            ips.extend(IP_PATTERN.findall(text))
            emails.extend(EMAIL_PATTERN.findall(text))
        except Exception as e:
            logger.warning("Failed to extract IOCs from XML component %s: %s", name, e)

    # Scan macro strings
    macro_text = " ".join(macro_strings)
    urls.extend(URL_PATTERN.findall(macro_text))
    ips.extend(IP_PATTERN.findall(macro_text))
    emails.extend(EMAIL_PATTERN.findall(macro_text))

    # Standardize unique elements
    unique_urls = list(set(urls))
    unique_ips = list(set(ips))
    unique_emails = list(set(emails))

    # Filter out local loopbacks
    suspicious_ips = [
        ip for ip in unique_ips
        if not ip.startswith("127.") and not ip.startswith("0.")
    ]

    # Classify URLs
    classified_urls = []
    suspicious_substrings = ["malware", "payload", "exploit", "phish", "trojan"]
    suspicious_words = ["bot", "rat", "c2", "cmd", "shell", "drop", "hack"]
    
    # Compile word boundary patterns once
    word_patterns = [re.compile(rf"\b{kw}\b", re.IGNORECASE) for kw in suspicious_words]
    
    # Cap URLs list at 20 entries
    for url in unique_urls[:20]:
        risk = "info"
        low_url = url.lower()
        
        # Match if any specific substring is present, or if any common keyword is a standalone word
        has_suspicious_substring = any(sub in low_url for sub in suspicious_substrings)
        has_suspicious_word = any(pattern.search(low_url) for pattern in word_patterns)
        
        if has_suspicious_substring or has_suspicious_word:
            risk = "danger"
        elif not url.startswith("https"):
            risk = "warn"
            
        classified_urls.append({"url": url, "risk": risk})

    iocs = {
        "urls": classified_urls,
        "ips": suspicious_ips,
        "emails": unique_emails
    }

    return iocs, xml_truncated, skipped_xml_files, xml_files_processed
