
import streamlit as st
from pathlib import Path
from datetime import datetime
from scanner.scanner import scan_website
from scanner.report_generator import generate_reports
from scanner.history_db import (
    initialize_database,
    save_scan,
    get_scan_history,
    get_scan_by_id
)


# =========================================
# PAGE CONFIGURATION
# =========================================

st.set_page_config(
    page_title="CyberGuard | Web Vulnerability Scanner",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =========================================
# LOAD CUSTOM CSS
# =========================================

CSS_FILE = Path(__file__).parent / "style.css"


def load_css():
    with open(CSS_FILE, "r", encoding="utf-8") as file:
        st.markdown(
            f"<style>{file.read()}</style>",
            unsafe_allow_html=True
        )


load_css()

# INITIALIZE DATABASE
initialize_database()

# =========================================
# SESSION STATE
# =========================================

if "scan_results" not in st.session_state:
    st.session_state.scan_results = None

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "report_files" not in st.session_state:
    st.session_state.report_files = None


# =========================================
# SIDEBAR
# =========================================

with st.sidebar:

    st.markdown(
        """
        <h2 style="color:#60A5FA; margin-bottom:0;">
            CYBERGUARD
        </h2>
        <p style="color:#94A3B8; font-size:12px;">
            WEB VULNERABILITY SCANNER
        </p>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.markdown("### Navigation")

    selected_page = st.radio(
        "Navigation",
       ["Dashboard", "Website Scanner", "Scan Reports", "Scan History"],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("### Scanner Status")

    st.markdown(
        """
        <p style="color:#34D399;">
            ● Scanner Engine Available
        </p>
        <p style="color:#94A3B8; font-size:12px;">
            Passive security assessment
        </p>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("Version 1.0.0")
    st.caption("Developed with Python and Streamlit")


# =========================================
# DASHBOARD HEADER
# =========================================

st.markdown(
    """
    <h1 style="margin-bottom:0;">
        Security Overview
    </h1>
    <p style="color:#64748B; margin-top:5px;">
        Monitor website security and identify potential
        configuration weaknesses.
    </p>
    """,
    unsafe_allow_html=True
)

st.divider()


# =========================================


# DASHBOARD PAGE
if selected_page == "Dashboard":
    st.subheader("Security Dashboard")

    results = st.session_state.scan_results
    history = get_scan_history()

    if history:
        total_scans = len(history)

        successful_scans = sum(
            1 for scan in history
            if scan[3] is not None and 200 <= scan[3] < 400
        )

        total_missing = sum(
            scan[4] or 0 for scan in history
        )

        latest_website = history[0][2]

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Scans", total_scans)
        col2.metric("Successful Responses", successful_scans)
        col3.metric("Missing Headers", total_missing)
        col4.metric("Latest HTTP Status", history[0][3] or "N/A")

        st.divider()

        st.subheader("Latest Scan Information")

        st.write("**Website:**", latest_website)
        st.write("**Scan Date & Time:**", history[0][1])

        if results:
            missing_headers = [
                item for item in results.get("security_headers", [])
                if item.get("status") == "Missing"
            ]

            severity_counts = {
                "High": 0,
                "Medium": 0,
                "Low": 0
            }

            for item in missing_headers:
                severity = item.get("severity")
                if severity in severity_counts:
                    severity_counts[severity] += 1

            st.divider()

            st.subheader("Latest Scan Findings")

            col1, col2, col3 = st.columns(3)

            col1.metric("High Priority", severity_counts["High"])
            col2.metric("Medium Priority", severity_counts["Medium"])
            col3.metric("Low Priority", severity_counts["Low"])

            st.bar_chart(severity_counts)

        st.divider()

        st.subheader("Security Assessment Modules")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("### Security Headers")
            st.write("HTTP security header configuration analysis.")

        with col2:
            st.markdown("### Cookie Security")
            st.write("Cookie attribute and protection checks.")

        with col3:
            st.markdown("### SSL/TLS")
            st.write("HTTPS certificate validation.")

    else:
        st.info("No scan records available. Open Website Scanner to begin.")

# =========================================
# WEBSITE SCANNER PAGE
# =========================================

elif selected_page == "Website Scanner":

    st.subheader("Website Security Scanner")

    st.write(
        "Enter an authorized website URL to perform "
        "a passive security assessment."
    )

    with st.container(border=True):

        url = st.text_input(
            "Target Website",
            placeholder="https://example.com"
        )

        scan_button = st.button(
            "Start Security Scan",
            type="primary",
            use_container_width=True
        )

    st.caption(
        "Only scan websites you own or have explicit permission to test."
    )

    if scan_button:

        if not url.strip():

            st.error("Please enter a website URL.")

        else:

            with st.spinner("Scanning website..."):

                results = scan_website(url.strip())

            if "error" in results:

                st.error(results["error"])

            else:

               results["scan_time"] = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

               save_scan(results)

               st.session_state.scan_results = results
               st.session_state.scan_history.append(results)
               st.session_state.report_files = generate_reports(results)

               st.success("Scan completed successfully!")

    # Display the latest scan results

    results = st.session_state.scan_results

    if results:

        st.divider()

        # Website information

        st.subheader("Website Information")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "HTTP Status",
            results["status_code"]
        )

        col1.caption("HTTP response status code")

        col2.metric(
            "Security Headers",
            len(results["security_headers"])
        )

        col2.caption("Headers checked")

        missing_count = sum(
            1 for item in results["security_headers"]
            if item["status"] == "Missing"
        )

        col3.metric(
            "Missing Headers",
            missing_count
        )

        col3.caption("Potential configuration gaps")

        st.write("**Final URL:**", results["final_url"])

        st.write("**Server:**", results["server"])

        st.divider()

        # Security header analysis

        st.subheader("Security Header Analysis")

        st.dataframe(
            results["security_headers"],
            use_container_width=True,
            hide_index=True
        )

        # Severity overview

        st.subheader("Severity Overview")

        severity_counts = {
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for item in results["security_headers"]:

            if item["status"] == "Missing":

                severity = item["severity"]

                if severity in severity_counts:
                    severity_counts[severity] += 1

        col1, col2, col3 = st.columns(3)

        col1.metric("🔴 High Priority", severity_counts["High"])
        col2.metric("🟠 Medium Priority", severity_counts["Medium"])
        col3.metric("🟢 Low Priority", severity_counts["Low"])

        st.bar_chart(severity_counts)

        st.caption(
            "Severity labels indicate preliminary configuration "
            "priorities, not confirmed exploitable vulnerabilities."
        )

        # Recommendations

        st.subheader("Recommended Actions")

        missing_headers = [
            item for item in results["security_headers"]
            if item["status"] == "Missing"
        ]

        if missing_headers:

            for item in missing_headers:

                with st.container(border=True):

                    st.markdown(
                        f"**{item['header']} - {item['severity']}**"
                    )

                    st.write(item["recommendation"])

        else:

            st.success("All checked security headers are present.")

        # Cookie analysis

        st.divider()

        st.subheader("Cookie Security")

        st.dataframe(
            results["cookies"],
            use_container_width=True,
            hide_index=True
        )

        # SSL/TLS analysis

        st.divider()

        st.subheader("SSL/TLS Certificate")

        ssl_info = results["ssl"]

        if ssl_info.get("status") == "Valid":
            st.success("SSL/TLS Certificate: Valid")
        elif ssl_info.get("status") == "Not checked":
            st.warning(ssl_info.get("message", "SSL/TLS check was not performed."))
        else:
            st.error("SSL/TLS Certificate: Invalid or verification failed")

        with st.container(border=True):
         for key, value in ssl_info.items():
            st.write(f"**{key.replace('_', ' ').title()}:** {value}")

        # Report downloads

        st.divider()

        st.subheader("Download Scan Reports")

        report_files = st.session_state.report_files

        if report_files:

            col1, col2 = st.columns(2)

            with col1:

                json_path = Path(report_files["json"])

                st.download_button(
                    "Download JSON Report",
                    data=json_path.read_bytes(),
                    file_name="scan_report.json",
                    mime="application/json",
                    use_container_width=True
                )

            with col2:

                csv_path = Path(report_files["csv"])

                st.download_button(
                    "Download CSV Report",
                    data=csv_path.read_bytes(),
                    file_name="scan_report.csv",
                    mime="text/csv",
                    use_container_width=True
                )


# =========================================

# SCAN REPORTS PAGE
elif selected_page == "Scan Reports":
    st.subheader("Scan Reports")

    report_files = st.session_state.report_files
    results = st.session_state.scan_results

    if report_files and results:
        st.success("Latest scan report is available.")

        st.write("**Website:**", results["final_url"])
        st.write("**HTTP Status:**", results["status_code"])

        col1, col2 = st.columns(2)

        with col1:
            json_path = Path(report_files["json"])

            if json_path.exists():
                st.download_button(
                    "Download JSON Report",
                    data=json_path.read_bytes(),
                    file_name="scan_report.json",
                    mime="application/json",
                    use_container_width=True
                )

        with col2:
            csv_path = Path(report_files["csv"])

            if csv_path.exists():
                st.download_button(
                    "Download CSV Report",
                    data=csv_path.read_bytes(),
                    file_name="scan_report.csv",
                    mime="text/csv",
                    use_container_width=True
                )

    else:
        st.info(
            "No reports available yet. "
            "Complete a website scan to generate reports."
        )




# SCAN HISTORY PAGE
elif selected_page == "Scan History":
    st.subheader("Scan History")
    st.write("View and inspect previously completed website scans.")

    history = get_scan_history()

    if history:
        st.success(f"{len(history)} scan(s) stored in the database.")

        history_data = []

        for scan in history:
            history_data.append({
                "Scan ID": scan[0],
                "Date & Time": scan[1],
                "Website": scan[2],
                "HTTP Status": scan[3],
                "Missing Headers": scan[4]
            })

        st.dataframe(
            history_data,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.subheader("View Individual Scan")

        scan_ids = [scan[0] for scan in history]

        selected_scan_id = st.selectbox(
            "Select Scan ID",
            scan_ids
        )

        selected_scan = get_scan_by_id(selected_scan_id)

        if selected_scan:
            st.markdown("### Scan Details")

            col1, col2 = st.columns(2)

            col1.metric("Scan ID", selected_scan[0])
            col2.metric("HTTP Status", selected_scan[3] or "N/A")

            st.write("**Website:**", selected_scan[2])
            st.write("**Date & Time:**", selected_scan[1])
            st.write("**Missing Security Headers:**", selected_scan[4])

        st.divider()

        st.subheader("Scan History Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Scans", len(history))

        successful_scans = sum(
            1 for scan in history
            if scan[3] is not None and 200 <= scan[3] < 400
        )

        col2.metric("Successful Responses", successful_scans)

        total_missing = sum(
            scan[4] or 0 for scan in history
        )

        col3.metric("Missing Headers", total_missing)

    else:
        st.info(
            "No scan history available yet. "
            "Complete a website scan to save your first record."
        )


# =========================================
# FOOTER
# =========================================

st.divider()

st.caption(
    "CyberGuard | Passive Web Security Assessment | Version 1.0.0"
)
