import hashlib
from typing import BinaryIO

def allowed_file(filename: str, allowed_extensions: set[str]) -> bool:
    """
    Check if the file name contains a dot followed by an allowed extension.
    
    Args:
        filename: Name of the uploaded file.
        allowed_extensions: Set of allowed file extensions (e.g. {'pdf'}).
        
    Returns:
        True if the file is allowed, False otherwise.
    """
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_extensions

def validate_magic_bytes(file_stream: BinaryIO) -> bool:
    """
    Verify that the uploaded file begins with a supported magic signature:
    - PDF: b"%PDF"
    - ZIP (DOCX/DOCM/XLSX/XLSM): b"PK\x03\x04"
    - OLE/CFBF: b"\xd0\xcf\x11\xe0"
    
    Reads the first 4 bytes of the stream and seeks back to 0.
    
    Args:
        file_stream: A file-like stream object representing the uploaded file.
        
    Returns:
        True if the file matches any supported signature, False otherwise.
    """
    header = file_stream.read(4)
    file_stream.seek(0)
    return header in (b"%PDF", b"PK\x03\x04", b"\xd0\xcf\x11\xe0")

def compute_hashes(filepath: str) -> tuple[str, str, str]:
    """
    Calculate MD5, SHA-1, and SHA-256 hashes for the file at the given path.
    
    Args:
        filepath: Absolute path to the file.
        
    Returns:
        A tuple of (md5_hash, sha1_hash, sha256_hash) hex strings.
    """
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()
