import os
import json
import time
import shutil
import math
import datetime
import concurrent.futures
from flask import Blueprint, request, jsonify, render_template, send_from_directory, current_app
from werkzeug.utils import secure_filename

from pdfscan_core.limiter import limiter
from pdfscan_core.utils import allowed_file, validate_magic_bytes
from pdfscan_core.analyzer import run_full_analysis

# Blueprint initialization
main_bp = Blueprint("main", __name__)

# Start time tracking for uptime calculation
START_TIME = time.time()

@main_bp.route("/")
def index():
    """Renders the main page UI."""
    return render_template("index.html")

@main_bp.route("/api/analyze", methods=["POST"])
@limiter.limit("10 per minute")
def analyze():
    """
    Accepts PDF file upload, performs security validation, and runs static analysis
    with a configurable execution timeout.
    """
    filepath = None
    try:
        # Check if file part exists
        if "file" not in request.files:
            return jsonify({"error": "No file uploaded"}), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({"error": "No file selected"}), 400

        # Validate file extension
        if not allowed_file(file.filename, current_app.config["ALLOWED_EXTENSIONS"]):
            allowed_str = ", ".join(sorted(list(current_app.config["ALLOWED_EXTENSIONS"])))
            return jsonify({"error": f"Unsupported file extension. Allowed formats: {allowed_str}"}), 400

        # Validate magic bytes BEFORE saving to disk
        if not validate_magic_bytes(file):
            return jsonify({"error": "Invalid file format: Magic bytes check failed."}), 400

        # Save file to uploads folder with secure filename
        filename = secure_filename(file.filename)
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        save_name = f"{timestamp}_{filename}"
        filepath = os.path.join(current_app.config["UPLOAD_FOLDER"], save_name)
        
        # Save file contents
        file.save(filepath)

        # Run static analysis within a ThreadPoolExecutor to enforce timeout limits (Windows-compatible)
        timeout = current_app.config["ANALYSIS_TIMEOUT"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(run_full_analysis, filepath, filename)
            try:
                result = future.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                current_app.logger.error("Analysis timed out for file: %s", filename)
                return jsonify({"error": "Analysis timed out. The file may be too complex or malformed."}), 504

        # Handle standardized parse errors safely
        if "parse_error" in result:
            return jsonify(result), 400

        # Save generated report to reports directory
        report_name = f"{timestamp}_{filename}.json"
        report_path = os.path.join(current_app.config["REPORTS_FOLDER"], report_name)
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        return jsonify(result)

    except Exception as e:
        # Prevent internal exception leakage to client
        current_app.logger.exception("An error occurred during static analysis: %s", str(e))
        return jsonify({"error": "Analysis failed: An internal error occurred."}), 500

    finally:
        # Clean up temporary uploaded file in all execution flows
        if filepath and os.path.exists(filepath):
            try:
                os.remove(filepath)
            except Exception as cleanup_err:
                current_app.logger.warning("Failed to remove temporary file %s: %s", filepath, cleanup_err)


@main_bp.route("/api/report/<path:filename>", methods=["GET"])
def get_report(filename):
    """
    Serves a specific JSON analysis report.
    Guarded against path traversal attacks.
    """
    # 1. Path traversal checks: reject if filename contains separators or is not json
    if ".." in filename or "/" in filename or "\\" in filename:
        return jsonify({"error": "Invalid report filename"}), 400

    if not filename.endswith(".json"):
        return jsonify({"error": "Invalid report format"}), 400

    return send_from_directory(current_app.config["REPORTS_FOLDER"], filename)


@main_bp.route("/api/reports", methods=["GET"])
def get_reports_list():
    """
    Returns a sorted, paginated list of saved analysis reports.
    """
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
    except ValueError:
        page = 1
        per_page = 20

    # Boundaries validation
    if page < 1:
        page = 1
    if per_page < 1:
        per_page = 20
    if per_page > 100:
        per_page = 100

    reports_dir = current_app.config["REPORTS_FOLDER"]
    os.makedirs(reports_dir, exist_ok=True)

    reports = []
    for filename in os.listdir(reports_dir):
        if filename.endswith(".json"):
            filepath = os.path.join(reports_dir, filename)
            if os.path.isfile(filepath):
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    
                    reports.append({
                        "filename": filename,
                        "analyzed_at": data.get("analyzed_at", ""),
                        "risk_score": data.get("risk_score", 0),
                        "severity": data.get("severity", "CLEAN")
                    })
                except Exception as e:
                    current_app.logger.warning("Failed to parse report file %s: %s", filename, e)

    # Sort reports by creation time descending (analyzed_at timestamp)
    reports.sort(key=lambda x: x.get("analyzed_at", ""), reverse=True)

    total = len(reports)
    pages = math.ceil(total / per_page)

    # Slice list for pagination
    start = (page - 1) * per_page
    end = start + per_page
    paginated_reports = reports[start:end]

    return jsonify({
        "reports": paginated_reports,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages
    })


@main_bp.route("/api/health", methods=["GET"])
def health():
    """
    Performs application health check, reporting uptime and disk space details.
    """
    uptime_seconds = int(time.time() - START_TIME)
    
    uploads_dir = current_app.config["UPLOAD_FOLDER"]
    reports_dir = current_app.config["REPORTS_FOLDER"]
    
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    uploads_usage = shutil.disk_usage(uploads_dir)
    reports_usage = shutil.disk_usage(reports_dir)

    return jsonify({
        "status": "ok",
        "version": "1.0.0",
        "uptime_seconds": uptime_seconds,
        "disk": {
            "uploads_free_mb": int(uploads_usage.free / (1024 * 1024)),
            "reports_free_mb": int(reports_usage.free / (1024 * 1024))
        }
    })

# Register Flask-Limiter exception handler for the Blueprint
@main_bp.errorhandler(429)
def ratelimit_handler(e):
    """Returns custom JSON error response when rate limit is exceeded."""
    return jsonify({"error": "Rate limit exceeded. Maximum 10 scans per minute."}), 429
