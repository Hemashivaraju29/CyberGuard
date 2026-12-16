
import csv
import json
from datetime import datetime
from pathlib import Path


REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"


def generate_reports(results):
    """
    Generates JSON and CSV security scan reports.
    """

    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_file = REPORT_DIR / f"scan_report_{timestamp}.json"

    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4, default=str)

    csv_file = REPORT_DIR / f"scan_report_{timestamp}.csv"

    findings = []

    for item in results.get("security_headers", []):
        findings.append({
            "category": "Security Header",
            "name": item["header"],
            "status": item["status"],
            "severity": item["severity"],
            "description": item["description"],
            "recommendation": item["recommendation"]
        })

    for item in results.get("cookies", []):
        findings.append({
            "category": "Cookie Security",
            "name": item["cookie"],
            "status": item.get("status", "Checked"),
            "severity": "Informational",
            "description": str(item),
            "recommendation": "Review cookie security attributes."
        })

    ssl_result = results.get("ssl", {})

    findings.append({
        "category": "SSL/TLS",
        "name": "Certificate",
        "status": ssl_result.get("status", "Unknown"),
        "severity": "Informational",
        "description": str(ssl_result),
        "recommendation": "Maintain a valid and trusted SSL/TLS certificate."
    })

    fieldnames = [
        "category",
        "name",
        "status",
        "severity",
        "description",
        "recommendation"
    ]

    with open(csv_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

    return {
        "json": str(json_file),
        "csv": str(csv_file)
    }
