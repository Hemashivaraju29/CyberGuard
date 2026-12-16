
def check_security_headers(response):
    """
    Checks important HTTP security headers and
    provides potential severity levels and recommendations.
    """

    security_headers = {
        "Content-Security-Policy": {
            "description": "Helps prevent cross-site scripting attacks.",
            "severity": "High",
            "recommendation": "Configure a suitable Content Security Policy."
        },
        "Strict-Transport-Security": {
            "description": "Enforces secure HTTPS connections.",
            "severity": "Medium",
            "recommendation": "Configure HTTP Strict Transport Security."
        },
        "X-Content-Type-Options": {
            "description": "Prevents MIME type sniffing.",
            "severity": "Low",
            "recommendation": "Set the header to nosniff."
        },
        "X-Frame-Options": {
            "description": "Helps prevent clickjacking attacks.",
            "severity": "Medium",
            "recommendation": "Configure an appropriate frame restriction."
        },
        "Referrer-Policy": {
            "description": "Controls referrer information shared by browsers.",
            "severity": "Low",
            "recommendation": "Configure a suitable Referrer Policy."
        },
        "Permissions-Policy": {
            "description": "Controls access to browser features.",
            "severity": "Low",
            "recommendation": "Restrict unnecessary browser features."
        }
    }

    results = []

    for header, details in security_headers.items():

        if header in response.headers:
            status = "Present"
            severity = "None"
        else:
            status = "Missing"
            severity = details["severity"]

        results.append({
            "header": header,
            "status": status,
            "severity": severity,
            "description": details["description"],
            "recommendation": details["recommendation"]
        })

    return results
