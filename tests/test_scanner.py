
import unittest
from unittest.mock import patch
from requests import Response

from scanner.header_checks import check_security_headers
from scanner.cookie_checker import check_cookies
from scanner.ssl_checker import check_ssl


class TestSecurityHeaders(unittest.TestCase):

    def test_present_security_header(self):
        response = Response()
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'"
        )

        results = check_security_headers(response)

        csp = next(
            item for item in results
            if item["header"] == "Content-Security-Policy"
        )

        self.assertEqual(csp["status"], "Present")
        self.assertEqual(csp["severity"], "None")

    def test_missing_security_headers(self):
        response = Response()
        results = check_security_headers(response)

        self.assertEqual(len(results), 6)

        for item in results:
            self.assertEqual(item["status"], "Missing")


class TestCookieChecker(unittest.TestCase):

    def test_no_cookies_found(self):
        response = Response()

        results = check_cookies(response)

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["cookie"],
            "No cookies found"
        )


class TestSSLChecker(unittest.TestCase):

    @patch("scanner.ssl_checker.socket.create_connection")
    def test_ssl_connection_error(self, mock_connection):
        mock_connection.side_effect = OSError(
            "Connection failed"
        )

        results = check_ssl("https://example.com")

        self.assertEqual(results["status"], "Error")


if __name__ == "__main__":
    unittest.main()
