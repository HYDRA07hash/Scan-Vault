import logging
from pdfscan_core.analyzer.entropy import calculate_stream_entropy

logger = logging.getLogger(__name__)

def check_office_entropy(zip_file) -> list[dict]:
    """
    Evaluates Shannon entropy on macro binaries and embedded objects (e.g. OLE streams).
    Flags any artifact with an entropy score exceeding 7.0.
    
    Args:
        zip_file: An opened zipfile.ZipFile object.
        
    Returns:
        A list of findings: [{"name": filename_string, "entropy": entropy_float}].
    """
    findings = []

    for name in zip_file.namelist():
        # Target OLE objects, embedded binaries, and macro files
        if any(kw in name for kw in ("embeddings/", "oleObject", "vbaProject.bin")):
            try:
                info = zip_file.getinfo(name)
                # Ignore directory entries
                if info.file_size > 0:
                    content = zip_file.read(name)
                    entropy = calculate_stream_entropy(content)
                    if entropy > 7.0:
                        findings.append({
                            "name": name.split("/")[-1],
                            "entropy": round(entropy, 4)
                        })
            except Exception as e:
                logger.warning("Failed to compute entropy on zip sub-component %s: %s", name, e)

    return findings
