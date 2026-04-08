from pathlib import Path
import shutil
import subprocess

from ml_model.model import calculate_risk
from scanner.feature_extractor import extract_features


BASE_DIR = Path(__file__).resolve().parent
IMAGE_NAME = "container-security-analyzer-demo"
REPORT_PATH = BASE_DIR / "data" / "report.json"
FALLBACK_REPORT = BASE_DIR / "data" / "sample_report.json"


def run_command(command):
    return subprocess.run(command, cwd=BASE_DIR, check=False, capture_output=True, text=True)


def run_scan():
    docker_exists = shutil.which("docker")
    trivy_exists = shutil.which("trivy")

    if not docker_exists or not trivy_exists:
        print("[scan] Docker or Trivy not found. Using bundled demo report instead.")
        REPORT_PATH.write_text(FALLBACK_REPORT.read_text(encoding="utf-8"), encoding="utf-8")
        return REPORT_PATH

    print("[scan] Building Docker image...")
    build_result = run_command(["docker", "build", "-t", IMAGE_NAME, "."])
    if build_result.returncode != 0:
        print(build_result.stderr.strip() or build_result.stdout.strip())
        print("[scan] Build failed. Falling back to demo report.")
        REPORT_PATH.write_text(FALLBACK_REPORT.read_text(encoding="utf-8"), encoding="utf-8")
        return REPORT_PATH

    print("[scan] Scanning image with Trivy...")
    scan_result = run_command(["trivy", "image", "--format", "json", "-o", str(REPORT_PATH), IMAGE_NAME])
    if scan_result.returncode != 0:
        print(scan_result.stderr.strip() or scan_result.stdout.strip())
        print("[scan] Scan failed. Falling back to demo report.")
        REPORT_PATH.write_text(FALLBACK_REPORT.read_text(encoding="utf-8"), encoding="utf-8")
        return REPORT_PATH

    return REPORT_PATH


def run_analysis(report_path):
    features = extract_features(report_path)
    risk = calculate_risk(features)

    print("\n===== ANALYSIS RESULT =====")
    print("Artifact:", features["metadata"]["artifact_name"])
    print("Risk Score:", risk["risk_score"])
    print("Risk Level:", risk["risk_level"])
    print("Total Vulnerabilities:", features["total_vulnerabilities"])
    print("Top Packages:", features["top_packages"])
    print("Recommendations:")
    for recommendation in features["recommendations"]:
        print("-", recommendation)


if __name__ == "__main__":
    report = run_scan()
    run_analysis(report)
