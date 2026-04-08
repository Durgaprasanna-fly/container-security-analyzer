def calculate_risk(features):
    total = max(features["total_vulnerabilities"], 1)

    severity_component = min(
        (
            features["critical"] * 18
            + features["high"] * 9
            + features["medium"] * 4
            + features["low"] * 1
        )
        / 120,
        1.0,
    )
    exposure_component = min(
        (
            features["avg_cvss"] / 10 * 0.5
            + features["max_cvss"] / 10 * 0.35
            + (features["exploitable_count"] / total) * 0.15
        ),
        1.0,
    )
    remediation_component = min(
        features["fix_ratio"] * 0.7 + (features["critical"] > 0) * 0.3,
        1.0,
    )
    coverage_component = min(features["results_with_findings"] / max(features["results_scanned"], 1), 1.0)

    weighted_score = (
        severity_component * 0.45
        + exposure_component * 0.25
        + remediation_component * 0.2
        + coverage_component * 0.1
    )

    score = round(weighted_score * 100, 1)

    if score >= 85:
        level = "CRITICAL"
    elif score >= 65:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "risk_score": score,
        "risk_level": level,
        "breakdown": {
            "severity": round(severity_component * 100, 1),
            "exposure": round(exposure_component * 100, 1),
            "remediation_urgency": round(remediation_component * 100, 1),
            "coverage": round(coverage_component * 100, 1),
        },
    }
