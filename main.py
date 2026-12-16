
from scanner.scanner import scan_website
from scanner.report_generator import generate_reports


def display_results(results):
    print("\n========== WEB VULNERABILITY SCANNER ==========")

    if "error" in results:
        print("Scan failed:", results["error"])
        return

    print("\nWebsite:", results["url"])
    print("Final URL:", results["final_url"])
    print("HTTP Status:", results["status_code"])
    print("Server:", results["server"])
    print("Content Type:", results["content_type"])

    print("\n========== SECURITY HEADERS ==========")

    for header in results["security_headers"]:
        print(
            f"{header['header']}: {header['status']}"
        )

    print("\n========== COOKIE SECURITY ==========")

    for cookie in results["cookies"]:
        print(cookie)

    print("\n========== SSL/TLS CHECK ==========")
    print(results["ssl"])

    print("\n========== SCAN COMPLETED ==========")


if __name__ == "__main__":
    target_url = input(
        "Enter a website URL you own or have permission to test: "
    ).strip()

    if target_url:
        scan_results = scan_website(target_url)
display_results(scan_results)

if "error" not in scan_results:
    report_files = generate_reports(scan_results)

    print("\n========== REPORTS GENERATED ==========")
    print("JSON:", report_files["json"])
    print("CSV:", report_files["csv"])
else:
        print("Please enter a valid website URL.")
