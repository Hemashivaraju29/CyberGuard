
import requests

from scanner.header_checks import check_security_headers
from scanner.ssl_checker import check_ssl
from scanner.cookie_checker import check_cookies


def scan_website(url):
    """
    Performs passive security checks on an authorized website.
    """

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        results = {
            "url": url,
            "final_url": response.url,
            "status_code": response.status_code,
            "server": response.headers.get(
                "Server", "Not disclosed"
            ),
            "content_type": response.headers.get(
                "Content-Type", "Not disclosed"
            ),
            "security_headers": check_security_headers(response),
            "cookies": check_cookies(response),
            "ssl": check_ssl(response.url)
            if response.url.startswith("https://")
            else {
                "status": "Not checked",
                "message": "Website uses HTTP instead of HTTPS."
            }
        }

        return results

    except requests.exceptions.RequestException as error:
        return {
            "url": url,
            "error": str(error)
        }
