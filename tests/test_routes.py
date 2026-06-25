import io
import json
import pytest

def create_mock_docx() -> bytes:
    """Helper to generate a ZIP-based mock DOCX in memory."""
    bio = io.BytesIO()
    with zipfile_writer(bio) as z:
        z.writestr("word/document.xml", "<xml><w:t>Attached template http://malicious.org</w:t></xml>")
        z.writestr("docProps/core.xml", "<xml><creator>Attacker</creator></xml>")
        z.writestr("word/_rels/document.xml.rels", "<xml></xml>")
    return bio.getvalue()

def create_mock_xlsx() -> bytes:
    """Helper to generate a ZIP-based mock XLSX in memory."""
    bio = io.BytesIO()
    with zipfile_writer(bio) as z:
        z.writestr("xl/workbook.xml", "<xml></xml>")
        z.writestr("docProps/core.xml", "<xml><creator>Attacker</creator></xml>")
    return bio.getvalue()

def create_mock_docm() -> bytes:
    """Helper to generate a ZIP-based mock DOCM in memory."""
    bio = io.BytesIO()
    with zipfile_writer(bio) as z:
        z.writestr("word/document.xml", "<xml></xml>")
        z.writestr("word/vbaProject.bin", b"AutoOpen macro code Shell cmd.exe execution")
        z.writestr("docProps/core.xml", "<xml></xml>")
    return bio.getvalue()

class zipfile_writer:
    """Minimal wrapper around zipfile.ZipFile for cleanly writing zipped data in-memory."""
    def __init__(self, bio):
        self.bio = bio
    def __enter__(self):
        import zipfile
        self.zip = zipfile.ZipFile(self.bio, "w")
        return self.zip
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.zip.close()


def test_analyze_valid_pdf(client, minimal_pdf):
    """
    GIVEN a valid minimal PDF
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 200 with schema version 2.0.
    """
    data = {
        "file": (io.BytesIO(minimal_pdf), "sample.pdf")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert body["filename"] == "sample.pdf"
    assert body["schema_version"] == "2.0"
    assert body["document_type"] == "PDF"
    assert "hashes" in body
    assert "risk_score" in body
    assert "severity" in body

def test_analyze_invalid_extension(client):
    """
    GIVEN a file with an invalid extension
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 400 with a detailed error.
    """
    data = {
        "file": (io.BytesIO(b"%PDF-1.4\n"), "sample.txt")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    
    body = json.loads(response.data)
    assert "error" in body
    assert "Unsupported file extension" in body["error"]

def test_analyze_magic_byte_failure(client):
    """
    GIVEN a file with an allowed extension but invalid magic bytes
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 400.
    """
    data = {
        "file": (io.BytesIO(b"NOTAPDFCONTENT\n"), "fake.pdf")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    
    body = json.loads(response.data)
    assert "error" in body
    assert "Magic bytes check failed" in body["error"]

def test_health_endpoint(client):
    """
    GIVEN the application health check endpoint
    WHEN calling GET /api/health
    THEN verify it returns uptime, version, and disk status.
    """
    response = client.get("/api/health")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert body["status"] == "ok"
    assert "uptime_seconds" in body
    assert "disk" in body
    assert "uploads_free_mb" in body["disk"]
    assert "reports_free_mb" in body["disk"]

def test_reports_pagination_shape(client):
    """
    GIVEN the saved reports endpoint
    WHEN calling GET /api/reports
    THEN verify the return JSON structure conforms to pagination standards.
    """
    response = client.get("/api/reports?page=1&per_page=5")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert "reports" in body
    assert "total" in body
    assert body["page"] == 1
    assert body["per_page"] == 5
    assert "pages" in body

def test_report_path_traversal_rejection(client):
    """
    GIVEN various path traversal payloads in filename parameters
    WHEN calling GET /api/report/<filename>
    THEN verify the requests are rejected with HTTP 400.
    """
    response1 = client.get("/api/report/..%2F..%2Fetc%2Fpasswd")
    assert response1.status_code == 400
    
    response2 = client.get("/api/report/reports\\secrets.json")
    assert response2.status_code == 400
    
    response3 = client.get("/api/report/report.txt")
    assert response3.status_code == 400

def test_docx_upload_support(client):
    """Verify that uploading a valid mock DOCX returns 200 with appropriate fields."""
    docx_bytes = create_mock_docx()
    data = {
        "file": (io.BytesIO(docx_bytes), "document.docx")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    body = json.loads(response.data)
    assert body["document_type"] == "DOCX"
    assert body["schema_version"] == "2.0"
    assert "hashes" in body
    assert "metadata" in body

def test_xlsx_upload_support(client):
    """Verify that uploading a valid mock XLSX returns 200 with appropriate fields."""
    xlsx_bytes = create_mock_xlsx()
    data = {
        "file": (io.BytesIO(xlsx_bytes), "sheet.xlsx")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    body = json.loads(response.data)
    assert body["document_type"] == "XLSX"

def test_unsupported_zip_rejection(client):
    """Verify that uploading a standard ZIP renamed to docx returns 400 with unsupported document parsing error."""
    bio = io.BytesIO()
    with zipfile_writer(bio) as z:
        z.writestr("random.txt", b"Random text contents")
    data = {
        "file": (io.BytesIO(bio.getvalue()), "document.docx")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    body = json.loads(response.data)
    assert body["parse_error"] == "unsupported_document"

def test_schema_version_present(client, minimal_pdf):
    """Verify that API responses contain the correct schema version field."""
    data = {"file": (io.BytesIO(minimal_pdf), "test.pdf")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    assert body.get("schema_version") == "2.0"

def test_analysis_stats_present(client):
    """Verify that analysis stats metrics are present in the response."""
    docx_bytes = create_mock_docx()
    data = {"file": (io.BytesIO(docx_bytes), "test.docx")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    assert "analysis_stats" in body
    assert "files_processed" in body["analysis_stats"]
    assert "xml_files_processed" in body["analysis_stats"]

def test_verdict_generation(client):
    """Verify that verdict mapping matches severity score correctly."""
    docx_bytes = create_mock_docx()
    data = {"file": (io.BytesIO(docx_bytes), "test.docx")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    assert "verdict" in body
    assert body["verdict"] in ("Low", "Medium", "High", "Critical")

def test_risk_score_generation(client):
    """Verify that risk scores are calculated and returned as integers."""
    docx_bytes = create_mock_docx()
    data = {"file": (io.BytesIO(docx_bytes), "test.docx")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    assert isinstance(body.get("risk_score"), int)

def test_pdf_response_schema_compatibility(client, minimal_pdf):
    """Verify that legacy PDF keys are preserved in responses for backwards compatibility."""
    data = {"file": (io.BytesIO(minimal_pdf), "test.pdf")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    # Check legacy fields
    assert "detection_count" in body
    assert "clean_count" in body
    assert "engine_count" in body
    assert "severity" in body
    assert "mitigation" in body
    assert "risk_factors" in body

def test_legacy_pdf_fields_present(client, minimal_pdf):
    """Double-check that exact key definitions are preserved for backwards compatibility."""
    data = {"file": (io.BytesIO(minimal_pdf), "test.pdf")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    body = json.loads(res.data)
    assert "filename" in body
    assert "filesize" in body
    assert "md5" in body
    assert "sha1" in body
    assert "sha256" in body

def test_office_response_schema_compatibility(client):
    """Verify that all PDF-compatible fields are returned for Office formats to avoid UI breakage."""
    docx_bytes = create_mock_docx()
    data = {"file": (io.BytesIO(docx_bytes), "test.docx")}
    res = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert res.status_code == 200
    body = json.loads(res.data)
    
    # Backwards compatibility check
    assert "filename" in body
    assert "filesize" in body
    assert "md5" in body
    assert "sha1" in body
    assert "sha256" in body
    assert "detection_count" in body
    assert "clean_count" in body
    assert "engine_count" in body
    assert "severity" in body
    assert "mitigation" in body
    assert "risk_factors" in body
    assert "objects" in body
    assert "keywords" in body
    assert "javascript" in body
    assert "urls" in body
    assert "ips" in body
    assert "emails" in body
    assert "exploits" in body
    assert "obfuscation" in body
    assert "detections" in body
    assert "analyzed_at" in body
    
    # Check objects keys
    obj = body["objects"]
    for k in ["total", "js", "streams", "embedded", "images", "actions", "uris", "forms", "encrypted"]:
        assert k in obj

