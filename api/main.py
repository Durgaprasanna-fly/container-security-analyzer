from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ml_model.model import calculate_risk
from scanner.feature_extractor import extract_features


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DASHBOARD_DIR = BASE_DIR / "dashboard"
DEFAULT_REPORT_PATH = DATA_DIR / "sample_report.json"


class AnalyzeRequest(BaseModel):
    report_path: str | None = None


app = FastAPI(
    title="Container Security Analyzer",
    description="Advanced container vulnerability scoring and dashboard API",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR), name="dashboard")


@app.get("/")
def home():
    return FileResponse(DASHBOARD_DIR / "index.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "container-security-analyzer",
        "default_report_available": DEFAULT_REPORT_PATH.exists(),
    }


@app.get("/api/report/default")
def default_report():
    return _build_analysis(DEFAULT_REPORT_PATH)


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest | None = None):
    requested_path = payload.report_path if payload else None
    report_path = Path(requested_path) if requested_path else DEFAULT_REPORT_PATH
    if not report_path.is_absolute():
        report_path = BASE_DIR / report_path

    return _build_analysis(report_path)


def _build_analysis(report_path: Path):
    if not report_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Report not found at {report_path}",
        )

    try:
        features = extract_features(report_path)
        risk = calculate_risk(features)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to process report: {exc}",
        ) from exc

    return {
        "success": True,
        "report_path": str(report_path),
        "summary": {
            "artifact_name": features["metadata"]["artifact_name"],
            "artifact_type": features["metadata"]["artifact_type"],
            "total_vulnerabilities": features["total_vulnerabilities"],
            "fixable": features["fixable"],
            "results_scanned": features["results_scanned"],
        },
        "risk": risk,
        "features": features,
    }
