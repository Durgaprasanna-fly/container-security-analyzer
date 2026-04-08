import json
from collections import Counter
from pathlib import Path


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_KEYS = [severity.lower() for severity in SEVERITY_ORDER]


def load_report(file_path):
    report_path = Path(file_path)
    with report_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def extract_features(file_path):
    data = load_report(file_path)

    severity_counts = Counter({key: 0 for key in SEVERITY_KEYS})
    target_breakdown = []
    package_counter = Counter()
    recommendation_set = set()

    total_vulnerabilities = 0
    fixable_count = 0
    results_with_findings = 0
    max_cvss = 0.0
    cvss_sum = 0.0
    cvss_count = 0
    exploitable_count = 0

    for result in data.get("Results", []):
        vulnerabilities = result.get("Vulnerabilities") or []
        if vulnerabilities:
            results_with_findings += 1

        target_counts = Counter({key: 0 for key in SEVERITY_KEYS})

        for vulnerability in vulnerabilities:
            severity = (vulnerability.get("Severity") or "UNKNOWN").upper()
            severity_key = severity.lower() if severity.lower() in severity_counts else "unknown"
            severity_counts[severity_key] += 1
            target_counts[severity_key] += 1
            total_vulnerabilities += 1

            package_name = vulnerability.get("PkgName") or "unknown-package"
            package_counter[package_name] += 1

            fixed_version = vulnerability.get("FixedVersion")
            if fixed_version:
                fixable_count += 1
                recommendation_set.add(f"Upgrade {package_name} to {fixed_version}")

            primary_cvss = _extract_cvss(vulnerability)
            if primary_cvss is not None:
                max_cvss = max(max_cvss, primary_cvss)
                cvss_sum += primary_cvss
                cvss_count += 1

            if vulnerability.get("ExploitabilityScore") or vulnerability.get("KnownExploited"):
                exploitable_count += 1

        target_breakdown.append(
            {
                "target": result.get("Target", "unknown-target"),
                "type": result.get("Type", "unknown"),
                "total": sum(target_counts.values()),
                "critical": target_counts["critical"],
                "high": target_counts["high"],
                "medium": target_counts["medium"],
                "low": target_counts["low"],
            }
        )

    total_findings = total_vulnerabilities or 1
    avg_cvss = round(cvss_sum / cvss_count, 2) if cvss_count else 0.0

    recommendations = sorted(recommendation_set)[:5]
    if severity_counts["critical"]:
        recommendations.insert(0, "Patch critical vulnerabilities immediately and redeploy the image")
    if severity_counts["high"]:
        recommendations.append("Prioritize high severity packages in the next release window")
    if not recommendations:
        recommendations.append("No immediate remediation required for the current report")

    return {
        "total_vulnerabilities": total_vulnerabilities,
        "critical": severity_counts["critical"],
        "high": severity_counts["high"],
        "medium": severity_counts["medium"],
        "low": severity_counts["low"],
        "unknown": severity_counts["unknown"],
        "fixable": fixable_count,
        "fix_ratio": round(fixable_count / total_findings, 2),
        "avg_cvss": avg_cvss,
        "max_cvss": round(max_cvss, 2),
        "exploitable_count": exploitable_count,
        "results_scanned": len(data.get("Results", [])),
        "results_with_findings": results_with_findings,
        "top_packages": [
            {"name": name, "count": count}
            for name, count in package_counter.most_common(5)
        ],
        "targets": target_breakdown,
        "recommendations": recommendations,
        "metadata": {
            "artifact_name": data.get("ArtifactName", "unknown-image"),
            "artifact_type": data.get("ArtifactType", "container_image"),
            "schema_version": data.get("SchemaVersion", 2),
        },
    }


def _extract_cvss(vulnerability):
    cvss = vulnerability.get("CVSS") or {}
    scores = []
    for vendor in cvss.values():
        if isinstance(vendor, dict):
            score = vendor.get("V3Score")
            if isinstance(score, (int, float)):
                scores.append(float(score))

    if scores:
        return max(scores)

    fallback_score = vulnerability.get("CVSSScore")
    if isinstance(fallback_score, (int, float)):
        return float(fallback_score)

    return None
