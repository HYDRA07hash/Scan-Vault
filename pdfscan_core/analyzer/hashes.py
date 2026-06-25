import hashlib

def calculate_hashes(raw: bytes) -> dict:
    """
    Calculates MD5, SHA-1, and SHA-256 hashes of raw file contents.
    
    Args:
        raw: Raw bytes of the document.
        
    Returns:
        A dictionary containing "md5", "sha1", and "sha256" hex digests.
    """
    return {
        "md5": hashlib.md5(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest()
    }
