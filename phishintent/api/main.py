from __future__ import annotations
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from phishintent.core.config import settings
from phishintent.core.schemas import ScanRequest, ScanResult
from phishintent.core.engine import scan

app = FastAPI(title=settings.app_name, version="1.1.0")


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse("""
    <!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>
    <title>PhishIntent Graph</title>
    <style>body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:#0b1120;color:#e5e7eb} .wrap{max-width:980px;margin:0 auto;padding:60px 24px} .card{background:#111827;border:1px solid #263244;border-radius:24px;padding:34px;box-shadow:0 25px 70px #0008} h1{font-size:42px;margin:0 0 12px}.pill{display:inline-block;background:#2563eb;color:white;padding:8px 12px;border-radius:999px;font-weight:700;font-size:13px} a{color:white;background:#2563eb;padding:12px 16px;border-radius:12px;text-decoration:none;display:inline-block;margin-right:10px;margin-top:18px}.muted{color:#94a3b8;line-height:1.6}</style>
    </head><body><div class='wrap'><div class='card'><span class='pill'>SOC Phishing Investigation Platform</span><h1>PhishIntent Graph v7</h1>
    <p class='muted'>Upload suspicious .eml files or URLs, generate polished SOC reports, inspect deception evidence, and copy SIEM hunting queries.</p>
    <a href='/docs'>Open Swagger Scanner</a><a href='/health'>Health Check</a></div></div></body></html>
    """)


@app.get("/health")
def health():
    return {"status": "ok", "app": settings.app_name, "network_enrichment": settings.enable_network_enrichment, "sandbox": settings.enable_sandbox}


@app.post("/scan", response_model=ScanResult)
def scan_content(request: ScanRequest):
    try:
        return scan(request)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {type(exc).__name__}: {exc}")


@app.post("/scan/email-file", response_model=ScanResult)
async def scan_email_file(
    file: UploadFile = File(...),
    enable_sandbox: bool | None = Form(default=None),
    enable_network_enrichment: bool | None = Form(default=None),
):
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    try:
        return scan(ScanRequest(input_type="email", content=raw.decode("utf-8", errors="ignore"), enable_sandbox=enable_sandbox, enable_network_enrichment=enable_network_enrichment))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {type(exc).__name__}: {exc}")


@app.get("/reports/{scan_id}/json")
def get_report_json(scan_id: str):
    path = settings.reports_dir / scan_id / "result.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(path, media_type="application/json", filename=f"{scan_id}-result.json")


@app.get("/reports/{scan_id}/html", response_class=HTMLResponse)
def get_report_html(scan_id: str):
    path = settings.reports_dir / scan_id / "report.html"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return HTMLResponse(path.read_text(encoding="utf-8"))


@app.get("/reports/{scan_id}/markdown")
def get_report_markdown(scan_id: str):
    path = settings.reports_dir / scan_id / "report.md"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(path, media_type="text/markdown", filename=f"{scan_id}-report.md")
