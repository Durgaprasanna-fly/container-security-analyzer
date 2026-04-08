# Container Security Analyzer

An upgraded container security project with a richer FastAPI backend, a modern dashboard, and a more realistic Trivy-style risk engine.

## What is included

- Advanced vulnerability feature extraction from Trivy JSON reports
- Weighted risk scoring using severity, exposure, remediation urgency, and scan coverage
- Interactive dashboard with severity charts, package insights, target breakdowns, and recommendations
- Demo dataset for local development even when Docker or Trivy are unavailable
- Fallback scan pipeline that copies demo data if a live scan cannot run

## Project structure

- `api/` FastAPI app and routes
- `scanner/` report parsing and feature extraction
- `ml_model/` risk scoring logic
- `dashboard/` single-page dashboard
- `data/` sample and generated scan reports

## Run locally

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the API and dashboard:

```bash
uvicorn api.main:app --reload
```

Open `http://127.0.0.1:8000` in your browser.

## API endpoints

- `GET /api/health`
- `GET /api/report/default`
- `POST /api/analyze`

Example request:

```json
{
  "report_path": "data/sample_report.json"
}
```

## Run the scan pipeline

```bash
python run_pipeline.py
```

If Docker or Trivy are missing, the pipeline automatically falls back to the bundled demo report.

## Run with Docker

```bash
docker build -t container-security-analyzer .
docker run -p 8000:8000 container-security-analyzer
```
