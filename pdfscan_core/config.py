import os
from dotenv import load_dotenv

# Load .env file at module level
load_dotenv()

class Config:
    """Application configuration configuration class loaded from environment variables."""
    UPLOAD_FOLDER: str = os.getenv("UPLOAD_FOLDER", "uploads")
    REPORTS_FOLDER: str = os.getenv("REPORTS_FOLDER", "reports")
    LOGS_FOLDER: str = os.getenv("LOGS_FOLDER", "logs")
    MAX_CONTENT_LENGTH: int = int(os.getenv("MAX_CONTENT_LENGTH", 10485760))
    ALLOWED_EXTENSIONS: set[str] = set(os.getenv("ALLOWED_EXTENSIONS", "pdf,docx,docm,xlsx,xlsm").split(","))
    ALLOWED_ORIGINS: str = os.getenv("ALLOWED_ORIGINS", "http://localhost:5000")
    ANALYSIS_TIMEOUT: int = int(os.getenv("ANALYSIS_TIMEOUT", 60))
    FLASK_DEBUG: str = os.getenv("FLASK_DEBUG", "false")
