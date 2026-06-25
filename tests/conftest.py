import os
import shutil
import pytest
from flask import Flask
from pdfscan_core import create_app
from pdfscan_core.config import Config

@pytest.fixture
def minimal_pdf() -> bytes:
    """
    Returns the raw bytes of a syntactically valid minimal PDF (~300 bytes).
    Contains a Catalog, Pages tree node, and a single Page object.
    Does not read from disk.
    """
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog /Pages 2 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n"
        b"endobj\n"
        b"3 0 obj\n"
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\n"
        b"endobj\n"
        b"xref\n"
        b"0 4\n"
        b"0000000000 65535 f\n"
        b"0000000009 00000 n\n"
        b"0000000052 00000 n\n"
        b"0000000101 00000 n\n"
        b"trailer\n"
        b"<< /Size 4 /Root 1 0 R >>\n"
        b"startxref\n"
        b"178\n"
        b"%%EOF\n"
    )

@pytest.fixture
def malicious_pdf() -> bytes:
    """
    Returns the raw bytes of a simulated malicious PDF document.
    Contains /OpenAction trigger, /JavaScript code, and an exploit signature (util.printf).
    """
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n"
        b"endobj\n"
        b"3 0 obj\n"
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\n"
        b"endobj\n"
        b"4 0 obj\n"
        b"<< /Type /Action /S /JavaScript /JS (util.printf\(\"CVE-2008-2992\"\);) >>\n"
        b"endobj\n"
        b"xref\n"
        b"0 5\n"
        b"0000000000 65535 f\n"
        b"trailer\n"
        b"<< /Size 5 /Root 1 0 R >>\n"
        b"startxref\n"
        b"150\n"
        b"%%EOF\n"
    )

@pytest.fixture
def app():
    """
    Creates and yields a test instance of the Flask application
    with test-specific folder paths. Cleans up test directories on teardown.
    """
    class TestConfig(Config):
        TESTING = True
        UPLOAD_FOLDER = "test_uploads"
        REPORTS_FOLDER = "test_reports"
        LOGS_FOLDER = "test_logs"
        ALLOWED_ORIGINS = "*"
        ANALYSIS_TIMEOUT = 5
        ALLOWED_EXTENSIONS = {"pdf", "docx", "docm", "xlsx", "xlsm"}

    flask_app = create_app(TestConfig)
    
    yield flask_app

    # Cleanup temporary test folders
    for folder in ["test_uploads", "test_reports", "test_logs"]:
        if os.path.exists(folder):
            try:
                shutil.rmtree(folder)
            except Exception:
                pass

@pytest.fixture
def client(app: Flask):
    """Returns a test client for Flask integration testing."""
    return app.test_client()
