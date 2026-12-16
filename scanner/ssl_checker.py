
import socket
import ssl
import certifi

from urllib.parse import urlparse


def check_ssl(url):
    """
    Checks the SSL/TLS certificate of a website.
    """

    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        port = parsed_url.port or 443

        if not hostname:
            return {
                "status": "Error",
                "message": "Invalid website URL."
            }

        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (hostname, port), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

                return {
                    "status": "Valid",
                    "hostname": hostname,
                    "issuer": certificate.get("issuer"),
                    "expires_on": certificate.get("notAfter")
                }

    except (OSError, ssl.SSLError, ValueError) as error:
        return {
            "status": "Error",
            "message": str(error)
        }
