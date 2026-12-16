# Web Vulnerability Scanner

## Project Overview

The Web Vulnerability Scanner is a Python-based passive web security assessment tool designed to identify common website security configuration issues.

It analyses HTTP responses, checks important security headers, examines cookie security attributes, and validates SSL/TLS certificates. It also generates downloadable JSON and CSV reports.

## Features

- HTTP response analysis
- Security header detection
- SSL/TLS certificate validation
- Cookie security attribute checking
- Security severity classification
- Remediation recommendations
- JSON and CSV report generation
- Interactive Streamlit dashboard
- Automated unit testing

## Technologies Used

- Python 3.11
- Requests
- BeautifulSoup4
- Streamlit
- Pandas
- Certifi
- Socket and SSL libraries
- Unittest

## Project Structure

```text
Web-Vulnerability-Scanner/
├── scanner/
│   ├── __init__.py
│   ├── scanner.py
│   ├── header_checks.py
│   ├── ssl_checker.py
│   ├── cookie_checker.py
│   └── report_generator.py
├── dashboard/
│   └── app.py
├── reports/
├── screenshots/
├── tests/
│   └── test_scanner.py
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

1. Clone the repository.
2. Navigate to the project directory.
3. Create and activate a virtual environment.
4. Install the dependencies.

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Run the scanner

```bash
python main.py
```

Enter a website URL when prompted.

### Run the dashboard

```bash
python -m streamlit run dashboard/app.py
```

Open the local Streamlit address displayed in the terminal.

## Reports

The scanner generates:

- JSON reports containing complete scan results.
- CSV reports containing findings, severity levels, descriptions, and recommendations.

Reports are saved in the `reports/` directory.

## Testing

Run automated tests using:

```bash
python -m unittest discover -s tests -v
```

## Security Notice

This tool performs passive security checks. Use it only on websites you own or have explicit permission to assess.

Missing security headers are configuration findings and do not automatically indicate exploitable vulnerabilities.

## Project Status

Core scanning, dashboard integration, report generation, and initial automated tests have been implemented.
