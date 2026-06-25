import xml.etree.ElementTree as ET
import logging

logger = logging.getLogger(__name__)

def parse_relationships(zip_file) -> tuple[list[str], bool]:
    """
    Parses all relationship (.rels) files inside the ZIP archive.
    Identifies external connections, UNC targets, and template injection attempts.
    
    Args:
        zip_file: An opened zipfile.ZipFile object.
        
    Returns:
        A tuple of (external_relationships_list, template_injection_detected_bool).
    """
    external_rels = []
    template_injection = False

    for name in zip_file.namelist():
        if name.endswith(".rels"):
            try:
                content = zip_file.read(name)
                root = ET.fromstring(content)
                for elem in root.iter():
                    local_tag = elem.tag.split("}")[-1]
                    if local_tag == "Relationship":
                        target = elem.get("Target")
                        target_mode = elem.get("TargetMode")
                        rel_type = elem.get("Type") or ""

                        if not target:
                            continue

                        # Check for template injection indicators in the relationship type
                        if "attachedTemplate" in rel_type:
                            # External target mode or template target pointing to external network locations is template injection
                            is_external_target = (target_mode == "External" or 
                                                  any(target.startswith(proto) for proto in ("http://", "https://", "ftp://", "file://", "\\\\")))
                            if is_external_target:
                                template_injection = True
                                # Also track it as an external relationship
                                external_rels.append(target)

                        # Capture external relationship links and UNC network paths
                        # UNC paths start with \\ or single \
                        if target_mode == "External" or any(target.startswith(proto) for proto in ("http://", "https://", "ftp://", "file://", "\\\\")):
                            if any(target.startswith(proto) for proto in ("http://", "https://", "ftp://", "file://", "\\\\")) or target.startswith("\\"):
                                external_rels.append(target)
            except Exception as e:
                logger.warning("Failed to parse relationship map %s: %s", name, e)

    return list(set(external_rels)), template_injection
