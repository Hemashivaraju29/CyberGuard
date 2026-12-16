
def check_cookies(response):
    """
    Checks security attributes of cookies returned by a website.
    """

    results = []

    cookies = response.cookies

    if not cookies:
        return [{
            "cookie": "No cookies found",
            "secure": "Not applicable",
            "httponly": "Not applicable",
            "samesite": "Not applicable",
            "status": "Informational"
        }]

    for cookie in cookies:
        secure = cookie.secure

        # Requests does not expose HttpOnly and SameSite
        # consistently through its cookie object.
        cookie_headers = response.headers.get(
            "Set-Cookie", ""
        )

        httponly = "httponly" in cookie_headers.lower()
        samesite = "samesite=" in cookie_headers.lower()

        results.append({
            "cookie": cookie.name,
            "secure": "Present" if secure else "Missing",
            "httponly": "Present" if httponly else "Missing",
            "samesite": "Present" if samesite else "Missing"
        })

    return results
