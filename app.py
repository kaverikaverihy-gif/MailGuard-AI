
import streamlit as st
import pandas as pd
import json
import os
import re
import ipaddress

from urllib.parse import urlparse
from datetime import datetime

from gmail_auth import connect_gmail, get_gmail_address
from gmail_reader import read_inbox
from gmail_integration import classify_email

# New feature imports
from features.url_checker import render_url_checker
from features.security_alerts import render_security_alerts
from features.pdf_reports import render_pdf_reports
from features.email_filters import render_email_filters
from features.model_analytics import render_model_analytics


# =====================================================
# PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="MailGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

HISTORY_FILE = "email_history.json"


# =====================================================
# CUSTOM COLOUR THEME
# =====================================================

st.markdown("""
<style>

.stApp {
    background: linear-gradient(
        135deg,
        #080812 0%,
        #11102b 50%,
        #17102f 100%
    );
    color: #ffffff;
}

[data-testid="stSidebar"] {
    background: linear-gradient(
        180deg,
        #100d27,
        #1d1238
    );
    border-right: 1px solid #493477;
}

h1, h2, h3, h4, p, label, span {
    color: #ffffff;
}

h1 {
    font-weight: 800 !important;
}

.stMarkdown, .stText, .stCaption {
    color: #e8e4f5;
}

div[data-testid="stMetric"] {
    background: linear-gradient(
        135deg,
        #21183f,
        #302052
    );
    border: 1px solid #6546a5;
    padding: 18px;
    border-radius: 15px;
}

div[data-testid="stMetricLabel"] {
    color: #d8c8ff !important;
}

div[data-testid="stMetricValue"] {
    color: #ffffff !important;
}

.stButton > button {
    background: linear-gradient(
        90deg,
        #7545d6,
        #a34fe0
    );
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 20px;
    font-weight: bold;
    width: 100%;
}

.stButton > button:hover {
    background: linear-gradient(
        90deg,
        #925ff0,
        #bd69f2
    );
    color: white;
    border: 1px solid #ffffff;
}

.stTextArea textarea,
.stTextInput input,
.stNumberInput input {
    background-color: #17152b !important;
    color: white !important;
    border: 1px solid #7652b5 !important;
    border-radius: 10px !important;
}

div[data-baseweb="select"] > div {
    background-color: #17152b;
    color: white;
    border: 1px solid #7652b5;
}

.stTabs [data-baseweb="tab"] {
    color: white;
}

hr {
    border-color: #493477;
}

div[data-testid="stExpander"] {
    background-color: #17152b;
    border: 1px solid #493477;
    border-radius: 12px;
}

div[data-testid="stAlert"] {
    border-radius: 12px;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# HISTORY FUNCTIONS
# =====================================================

def load_history():

    if os.path.exists(HISTORY_FILE):

        try:
            with open(
                HISTORY_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                data = json.load(file)

                return data if isinstance(data, list) else []

        except (json.JSONDecodeError, OSError):
            return []

    return []


def save_history():

    with open(
        HISTORY_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            st.session_state.history,
            file,
            indent=4
        )


# =====================================================
# SESSION STATE
# =====================================================

if "history" not in st.session_state:
    st.session_state.history = load_history()

if "gmail_service" not in st.session_state:
    st.session_state.gmail_service = None

if "gmail_address" not in st.session_state:
    st.session_state.gmail_address = None

if "scan_results" not in st.session_state:
    st.session_state.scan_results = []

if "scan_message" not in st.session_state:
    st.session_state.scan_message = ""


# =====================================================
# HELPER FUNCTIONS
# =====================================================

def format_confidence(value):

    try:

        confidence = float(value)

        if 0 <= confidence <= 1:
            confidence *= 100

        confidence = max(
            0,
            min(confidence, 100)
        )

        return f"{confidence:.2f}%"

    except (ValueError, TypeError):
        return "Not available"


def normalize_label(label):

    label = str(label).strip().upper()

    if "PHISH" in label:
        return "PHISHING"

    if "SPAM" in label:
        return "SPAM"

    if (
        "SAFE" in label
        or "HAM" in label
        or "LEGIT" in label
    ):
        return "SAFE"

    return label


def get_detection_color(label):

    if label == "SAFE":
        return "#20c997"

    if label == "SPAM":
        return "#ffb020"

    if label == "PHISHING":
        return "#ff4d6d"

    return "#a78bfa"


def add_to_history(
    subject,
    sender,
    label,
    confidence,
    email_id=None
):

    if email_id:

        already_exists = any(
            item.get("email_id") == email_id
            for item in st.session_state.history
        )

        if already_exists:
            return

    record = {
        "email_id": email_id,
        "subject": subject,
        "sender": sender,
        "label": label,
        "confidence": format_confidence(confidence),
        "checked_at": datetime.now().strftime(
            "%d-%m-%Y %I:%M %p"
        )
    }

    st.session_state.history.insert(
        0,
        record
    )

    save_history()


def classify_message(email_text):

    result = classify_email(email_text)

    if isinstance(result, dict):

        label = result.get(
            "label",
            "UNKNOWN"
        )

        confidence = result.get(
            "confidence",
            0
        )

    else:

        label = result
        confidence = 0

    return normalize_label(label), confidence


def get_email_text(email):

    return (
        email.get("body")
        or email.get("text")
        or email.get("snippet")
        or "No email body available."
    )


# =====================================================
# PHISHING ANALYSIS FUNCTIONS
# =====================================================

URGENT_PHRASES = [
    "act immediately",
    "urgent action required",
    "account will be suspended",
    "account will be closed",
    "verify immediately",
    "within 24 hours",
    "immediate action",
    "your account is blocked",
    "final warning",
    "limited time",
    "act now"
]

CREDENTIAL_PHRASES = [
    "enter your password",
    "share your password",
    "confirm your password",
    "verify your password",
    "provide your login details",
    "send your otp",
    "share your otp",
    "enter your otp",
    "confirm your bank details",
    "credit card details",
    "bank account details"
]

PAYMENT_PHRASES = [
    "send money",
    "transfer money",
    "make a payment immediately",
    "pay now to avoid",
    "claim your reward",
    "you have won",
    "prize money",
    "claim your prize"
]

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rb.gy"
}


def extract_urls(text):

    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

    found = re.findall(
        pattern,
        text or "",
        flags=re.IGNORECASE
    )

    urls = []

    for url in found:

        url = url.rstrip(
            ".,;:!?)\"]}"
        )

        if url not in urls:
            urls.append(url)

    return urls


def inspect_url(url):

    findings = []

    try:

        normalized = (
            url
            if url.lower().startswith(
                ("http://", "https://")
            )
            else "http://" + url
        )

        parsed = urlparse(normalized)

        hostname = (
            parsed.hostname or ""
        ).lower()

        if not hostname:
            return ["Could not identify the web address"]

        if parsed.scheme.lower() == "http":
            findings.append(
                "Uses an unencrypted HTTP connection"
            )

        if "@" in parsed.netloc:
            findings.append(
                "Contains an @ symbol in the web address"
            )

        try:

            ipaddress.ip_address(hostname)

            findings.append(
                "Uses an IP address instead of a domain name"
            )

        except ValueError:
            pass

        if (
            hostname.startswith("xn--")
            or ".xn--" in hostname
        ):

            findings.append(
                "Contains internationalized domain encoding"
            )

        if hostname in SHORTENED_DOMAINS:

            findings.append(
                "Uses a shortened URL that hides its destination"
            )

        if len(hostname) > 70:

            findings.append(
                "Has an unusually long domain name"
            )

        if hostname.count(".") >= 4:

            findings.append(
                "Contains many domain sublevels"
            )

        if not findings:

            findings.append(
                "No obvious URL warning signs found"
            )

    except Exception:

        findings.append(
            "Could not fully inspect this URL"
        )

    return findings


def analyze_email(email_text):

    text = str(email_text or "")

    lower_text = text.lower()

    reasons = []

    for phrase in URGENT_PHRASES:

        if phrase in lower_text:

            reasons.append(
                f"Urgency warning: Contains the phrase '{phrase}'."
            )

    for phrase in CREDENTIAL_PHRASES:

        if phrase in lower_text:

            reasons.append(
                f"Sensitive information request: Contains '{phrase}'."
            )

    for phrase in PAYMENT_PHRASES:

        if phrase in lower_text:

            reasons.append(
                f"Payment or reward warning: Contains '{phrase}'."
            )

    urls = extract_urls(text)

    url_results = []

    for url in urls:

        findings = inspect_url(url)

        url_results.append({
            "url": url,
            "findings": findings
        })

        for finding in findings:

            if finding != "No obvious URL warning signs found":

                reasons.append(
                    f"Link warning: {finding} ({url})"
                )

    if len(reasons) >= 4:
        risk_level = "HIGH"

    elif len(reasons) >= 2:
        risk_level = "MEDIUM"

    elif len(reasons) == 1:
        risk_level = "LOW"

    else:
        risk_level = "NO OBVIOUS INDICATORS"

    if not reasons:

        reasons.append(
            "No warning signs from the current rule checks were found."
        )

    return {
        "risk_level": risk_level,
        "reasons": reasons,
        "urls": url_results,
        "warning_count": len(reasons)
    }


def display_phishing_analysis(result):

    st.markdown("---")

    st.subheader(
        "📊 Phishing Analysis Result"
    )

    risk = result["risk_level"]

    if risk == "HIGH":

        st.error(
            "🔴 HIGH — Multiple warning signs found."
        )

    elif risk == "MEDIUM":

        st.warning(
            "🟠 MEDIUM — Some warning signs found."
        )

    elif risk == "LOW":

        st.warning(
            "🟡 LOW — A warning sign was found."
        )

    else:

        st.success(
            "🟢 NO OBVIOUS INDICATORS FOUND"
        )

    st.metric(
        "Warning Indicators",
        result["warning_count"]
    )

    st.subheader("🔎 Analysis Reasons")

    for reason in result["reasons"]:
        st.write("• " + reason)

    st.subheader("🔗 URL Inspection")

    if result["urls"]:

        for item in result["urls"]:

            with st.expander(item["url"]):

                for finding in item["findings"]:
                    st.write("• " + finding)

    else:

        st.info(
            "No URLs were found in this email."
        )

    st.warning(
        "These are rule-based warning indicators, not proof of phishing. "
        "No detected warning signs does not guarantee that an email is safe. "
        "Do not open suspicious links or share passwords or OTPs."
    )


# =====================================================
# HEADER
# =====================================================

def show_header():

    st.title("🛡️ MailGuard AI")

    st.caption(
        "Intelligent Email Spam & Phishing Detection System"
    )

    st.markdown("---")


show_header()


# =====================================================
# SIDEBAR NAVIGATION
# =====================================================

with st.sidebar:

    st.title("🛡️ MailGuard AI")

    st.caption("Email Security Dashboard")

    st.markdown("---")

    page = st.radio(
        "NAVIGATION",
        [
            "Dashboard",
            "Gmail Connection",
            "Inbox Scanner",
            "Manual Email Check",
            "Phishing Analysis",
            "URL Security Checker",
            "Security Alerts",
            "PDF Security Reports",
            "Email Search & Filters",
            "Model Analytics",
            "History",
            "Model Information"
        ]
    )

    st.markdown("---")

    if st.session_state.gmail_address:

        st.success("Gmail Connected")

        st.caption(
            st.session_state.gmail_address
        )

    else:

        st.warning("Gmail Not Connected")

    st.markdown("---")

    st.caption("Powered by Machine Learning")


# =====================================================
# DASHBOARD
# =====================================================

if page == "Dashboard":

    import plotly.express as px

    st.title(
        "🛡️ MailGuard AI - Security Center"
    )

    st.write(
        "Welcome to your intelligent email security monitoring dashboard."
    )

    history = st.session_state.history

    total = len(history)

    safe = sum(
        x.get("label") == "SAFE"
        for x in history
    )

    spam = sum(
        x.get("label") == "SPAM"
        for x in history
    )

    phishing = sum(
        x.get("label") == "PHISHING"
        for x in history
    )

    st.markdown("## 📊 Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("📧 Emails Checked", total)
    c2.metric("🟢 Safe Emails", safe)
    c3.metric("🟠 Spam Emails", spam)
    c4.metric("🔴 Phishing Emails", phishing)

    st.markdown("---")

    st.subheader(
        "📈 Email Detection Analytics"
    )

    if total > 0:

        chart_data = pd.DataFrame({
            "Category": [
                "Safe",
                "Spam",
                "Phishing"
            ],
            "Emails": [
                safe,
                spam,
                phishing
            ]
        })

        col1, col2 = st.columns(2)

        with col1:

            fig = px.pie(
                chart_data,
                names="Category",
                values="Emails",
                hole=0.55,
                title="Email Classification"
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="white"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        with col2:

            fig2 = px.bar(
                chart_data,
                x="Category",
                y="Emails",
                color="Category",
                title="Detection Distribution",
                color_discrete_map={
                    "Safe": "#20c997",
                    "Spam": "#ffb020",
                    "Phishing": "#ff4d6d"
                }
            )

            fig2.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="white",
                showlegend=False
            )

            st.plotly_chart(
                fig2,
                use_container_width=True
            )

    else:

        st.info(
            "No emails have been checked yet. "
            "Connect Gmail and scan your inbox to see analytics."
        )

    st.markdown("---")

    st.subheader("🚨 Security Alerts")

    if phishing > 0:

        st.error(
            f"{phishing} email(s) in your saved history "
            "were classified as potentially phishing."
        )

    else:

        st.success(
            "No phishing classifications in saved history."
        )

    if spam > 0:

        st.warning(
            f"{spam} email(s) in your saved history were classified as spam."
        )

    st.markdown("---")

    st.subheader("📩 Recent Email Activity")

    if history:

        recent = pd.DataFrame(
            history[:5]
        )

        columns = [
            x for x in [
                "subject",
                "sender",
                "label",
                "confidence",
                "checked_at"
            ]
            if x in recent.columns
        ]

        st.dataframe(
            recent[columns],
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info(
            "Your recent email activity will appear here."
        )

    st.markdown("---")

    st.subheader("🔐 Security Tools")

    feature_data = [
        (
            "🔍",
            "Phishing Analysis",
            "Explain suspicious email indicators."
        ),
        (
            "🔗",
            "URL Security Checker",
            "Inspect links found in email messages."
        ),
        (
            "📨",
            "Email Search & Filters",
            "Search and filter scanned emails."
        ),
        (
            "🔔",
            "Security Alerts",
            "Review suspicious email notifications."
        ),
        (
            "📄",
            "PDF Security Reports",
            "Generate downloadable reports."
        ),
        (
            "🤖",
            "Model Analytics",
            "Review machine learning performance."
        )
    ]

    cols = st.columns(3)

    for index, (icon, name, description) in enumerate(feature_data):

        with cols[index % 3]:

            with st.container(border=True):

                st.subheader(
                    f"{icon} {name}"
                )

                st.write(description)

    st.markdown("---")

    st.subheader("🤖 Machine Learning Model")

    m1, m2, m3 = st.columns(3)

    m1.metric(
        "Algorithm",
        "Logistic Regression"
    )

    m2.metric(
        "Feature Extraction",
        "TF-IDF"
    )

    m3.metric(
        "Reported Accuracy",
        "97.64%"
    )

    st.info(
        "Dashboard statistics show saved detection history, not a live Gmail "
        "scan. Reported model accuracy does not guarantee correct predictions."
    )


# =====================================================
# GMAIL CONNECTION
# =====================================================

elif page == "Gmail Connection":

    st.title(
        "📧 Connect Your Original Gmail Account"
    )

    st.write(
        "Connect the Gmail account whose inbox you want MailGuard AI to scan."
    )

    st.info(
        "MailGuard uses Gmail's read-only permission. "
        "It can read messages for scanning, but it cannot send or delete emails."
    )

    if st.session_state.gmail_address:

        st.success(
            f"Connected Gmail Account: {st.session_state.gmail_address}"
        )

    col1, col2 = st.columns(2)

    with col1:

        if st.button(
            "Connect / Use Saved Gmail Account"
        ):

            try:

                with st.spinner(
                    "Connecting to Gmail..."
                ):

                    service = connect_gmail(
                        force_login=False
                    )

                    if service:

                        st.session_state.gmail_service = service

                        st.session_state.gmail_address = (
                            get_gmail_address(service)
                        )

                        st.success(
                            "Gmail connected successfully!"
                        )

                        st.rerun()

            except Exception as e:

                st.error(
                    f"Gmail connection failed: {e}"
                )

    with col2:

        if st.button(
            "Switch Gmail Account"
        ):

            try:

                with st.spinner(
                    "Opening Google account selection..."
                ):

                    service = connect_gmail(
                        force_login=True
                    )

                    if service:

                        st.session_state.gmail_service = service

                        st.session_state.gmail_address = (
                            get_gmail_address(service)
                        )

                        st.success(
                            "New Gmail account connected!"
                        )

                        st.rerun()

            except Exception as e:

                st.error(
                    f"Could not switch Gmail account: {e}"
                )

    if st.session_state.gmail_service:

        st.markdown("---")

        st.success(
            "Your Gmail connection is ready."
        )

        st.write(
            "Go to **Inbox Scanner** to scan your actual inbox."
        )


# =====================================================
# INBOX SCANNER
# =====================================================

elif page == "Inbox Scanner":

    st.title("📬 Gmail Inbox Scanner")

    st.write(
        "Scan actual emails received in your connected Gmail inbox."
    )

    if not st.session_state.gmail_service:

        st.warning(
            "Please connect your Gmail account first."
        )

        st.info(
            "Select Gmail Connection from the sidebar."
        )

    else:

        st.success(
            f"Connected Account: {st.session_state.gmail_address}"
        )

        max_emails = st.selectbox(
            "Number of recent emails to scan",
            [5, 10, 20, 30, 50],
            index=1
        )

        if st.button(
            "🔍 Scan My Gmail Inbox"
        ):

            st.session_state.scan_results = []

            st.session_state.scan_message = ""

            try:

                with st.spinner(
                    "Fetching emails from your Gmail inbox..."
                ):

                    emails = read_inbox(
                        max_emails=max_emails,
                        service=st.session_state.gmail_service
                    )

                    if not emails:

                        st.warning(
                            "No emails were returned from your inbox."
                        )

                    else:

                        for email in emails:

                            subject = email.get(
                                "subject",
                                "No Subject"
                            )

                            sender = email.get(
                                "sender",
                                "Unknown Sender"
                            )

                            body = get_email_text(email)

                            email_id = email.get("id")

                            label, confidence = classify_message(
                                body
                            )

                            result = {
                                "id": email_id,
                                "subject": subject,
                                "sender": sender,
                                "body": body,
                                "label": label,
                                "confidence": confidence,
                                "date": email.get(
                                    "date",
                                    "Not available"
                                )
                            }

                            st.session_state.scan_results.append(
                                result
                            )

                            add_to_history(
                                subject,
                                sender,
                                label,
                                confidence,
                                email_id
                            )

                        st.session_state.scan_message = (
                            f"Successfully checked {len(emails)} email(s)."
                        )

            except Exception as e:

                st.error(
                    f"Inbox scanning failed: {e}"
                )

        if st.session_state.scan_message:

            st.success(
                st.session_state.scan_message
            )

        if st.session_state.scan_results:

            results = st.session_state.scan_results

            safe_total = sum(
                1 for item in results
                if item["label"] == "SAFE"
            )

            spam_total = sum(
                1 for item in results
                if item["label"] == "SPAM"
            )

            phishing_total = sum(
                1 for item in results
                if item["label"] == "PHISHING"
            )

            st.markdown("---")

            st.subheader("📊 Scan Summary")

            a, b, c = st.columns(3)

            a.metric("Safe", safe_total)
            b.metric("Spam", spam_total)
            c.metric("Phishing", phishing_total)

            st.markdown("---")

            st.subheader(
                "📨 Scanned Email Results"
            )

            for index, item in enumerate(results):

                label = item["label"]

                confidence = format_confidence(
                    item["confidence"]
                )

                with st.expander(
                    f"{index + 1}. {item['subject']} — {label}",
                    expanded=(label == "PHISHING")
                ):

                    st.write(
                        f"**From:** {item['sender']}"
                    )

                    st.write(
                        f"**Date:** {item['date']}"
                    )

                    st.write(
                        f"**Detection:** {label}"
                    )

                    st.write(
                        f"**Model Confidence:** {confidence}"
                    )

                    st.markdown(
                        "**Email Content:**"
                    )

                    st.text(
                        str(item["body"])[:5000]
                    )

                    if label == "PHISHING":

                        st.error(
                            "Potential phishing email detected. "
                            "Verify the sender independently."
                        )

                    elif label == "SPAM":

                        st.warning(
                            "This email was classified as spam."
                        )

                    else:

                        st.success(
                            "Classified as safe by the model. "
                            "Still check unexpected links and attachments."
                        )


# =====================================================
# MANUAL EMAIL CHECK
# =====================================================

elif page == "Manual Email Check":

    st.title(
        "🔍 Manual Email Security Check"
    )

    st.write(
        "Paste the content of an email below to check its classification."
    )

    email_subject = st.text_input(
        "Email Subject",
        placeholder="Enter the email subject"
    )

    email_sender = st.text_input(
        "Sender",
        placeholder="Enter sender email address (optional)"
    )

    email_text = st.text_area(
        "Email Content",
        height=250,
        placeholder="Paste your email message here..."
    )

    if st.button(
        "Check Email Security"
    ):

        if not email_text.strip():

            st.warning(
                "Please enter email content first."
            )

        else:

            try:

                with st.spinner(
                    "Checking email..."
                ):

                    label, confidence = classify_message(
                        email_text
                    )

                    st.markdown("---")

                    st.subheader(
                        "Detection Result"
                    )

                    st.metric(
                        "Classification",
                        label
                    )

                    st.metric(
                        "Model Confidence",
                        format_confidence(confidence)
                    )

                    if label == "PHISHING":

                        st.error(
                            "Potential phishing email detected. "
                            "Verify the sender independently before trusting it."
                        )

                    elif label == "SPAM":

                        st.warning(
                            "This email was classified as spam."
                        )

                    elif label == "SAFE":

                        st.success(
                            "This email was classified as safe by the model."
                        )

                    else:

                        st.info(
                            "Model returned: " + label
                        )

                    add_to_history(
                        email_subject or "Manual Email",
                        email_sender or "Not provided",
                        label,
                        confidence
                    )

            except Exception as e:

                st.error(
                    f"Email checking failed: {e}"
                )


# =====================================================
# PHISHING ANALYSIS
# =====================================================

elif page == "Phishing Analysis":

    st.title(
        "🔍 Phishing Email Analysis"
    )

    st.write(
        "Analyze emails to identify common phishing warning signs."
    )

    st.info(
        "This feature uses rule-based checks. Its findings are indicators, "
        "not proof that an email is malicious or safe."
    )

    gmail_tab, manual_tab = st.tabs([
        "📧 Analyze Scanned Gmail",
        "✍️ Analyze Manually"
    ])

    with gmail_tab:

        scanned_emails = st.session_state.scan_results

        if scanned_emails:

            selected_index = st.selectbox(
                "Select an email from your Gmail scan",
                range(len(scanned_emails)),
                format_func=lambda i: (
                    f"{scanned_emails[i].get('subject', 'No Subject')} "
                    f"({scanned_emails[i].get('label', 'UNKNOWN')})"
                )
            )

            selected_email = scanned_emails[
                selected_index
            ]

            st.write(
                "**Subject:**",
                selected_email.get("subject")
            )

            st.write(
                "**Sender:**",
                selected_email.get("sender")
            )

            st.write(
                "**ML Classification:**",
                selected_email.get("label")
            )

            analysis_text = (
                selected_email.get("body")
                or selected_email.get("snippet")
                or ""
            )

            result = analyze_email(
                analysis_text
            )

            display_phishing_analysis(
                result
            )

        else:

            st.info(
                "No scanned Gmail emails are available. "
                "Connect Gmail and scan your inbox first."
            )

    with manual_tab:

        manual_email = st.text_area(
            "Paste email content",
            height=250,
            placeholder="Paste the complete email message here...",
            key="phishing_manual_text"
        )

        if st.button(
            "🔍 Analyze Email",
            key="analyze_phishing_manual"
        ):

            if not manual_email.strip():

                st.warning(
                    "Please paste an email first."
                )

            else:

                result = analyze_email(
                    manual_email
                )

                display_phishing_analysis(
                    result
                )


# =====================================================
# URL SECURITY CHECKER
# =====================================================

elif page == "URL Security Checker":

    render_url_checker()


# =====================================================
# SECURITY ALERTS
# =====================================================

elif page == "Security Alerts":

    render_security_alerts(
        st.session_state.history
    )


# =====================================================
# PDF SECURITY REPORTS
# =====================================================

elif page == "PDF Security Reports":

    render_pdf_reports(
        st.session_state.history
    )


# =====================================================
# EMAIL SEARCH AND FILTERS
# =====================================================

elif page == "Email Search & Filters":

    render_email_filters(
        st.session_state.scan_results,
        st.session_state.history
    )


# =====================================================
# MODEL ANALYTICS
# =====================================================

elif page == "Model Analytics":

    render_model_analytics()


# =====================================================
# HISTORY
# =====================================================

elif page == "History":

    st.title(
        "📊 Email Detection History"
    )

    st.write(
        "All previously checked Gmail and manually entered emails appear here."
    )

    history = st.session_state.history

    if not history:

        st.info(
            "No detection history available yet."
        )

    else:

        df = pd.DataFrame(history)

        total = len(df)

        safe = sum(
            df["label"] == "SAFE"
        )

        spam = sum(
            df["label"] == "SPAM"
        )

        phishing = sum(
            df["label"] == "PHISHING"
        )

        a, b, c, d = st.columns(4)

        a.metric("Total", total)
        b.metric("Safe", safe)
        c.metric("Spam", spam)
        d.metric("Phishing", phishing)

        st.markdown("---")

        display_columns = [
            column for column in [
                "subject",
                "sender",
                "label",
                "confidence",
                "checked_at"
            ]
            if column in df.columns
        ]

        st.dataframe(
            df[display_columns],
            use_container_width=True,
            hide_index=True
        )

        csv_data = df[display_columns].to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "⬇️ Download History as CSV",
            data=csv_data,
            file_name="mailguard_history.csv",
            mime="text/csv"
        )

        st.markdown("---")

        if st.button(
            "Clear All History"
        ):

            st.session_state.history = []

            save_history()

            st.success(
                "History cleared."
            )

            st.rerun()


# =====================================================
# MODEL INFORMATION
# =====================================================

elif page == "Model Information":

    st.title(
        "🤖 Machine Learning Model Information"
    )

    st.write(
        "MailGuard AI uses a trained machine learning model "
        "to classify email messages."
    )

    st.markdown("### Model Details")

    st.write(
        "**Algorithm:** Logistic Regression"
    )

    st.write(
        "**Feature Extraction:** TF-IDF Vectorization"
    )

    st.write(
        "**Dataset Size:** 365,319 emails"
    )

    st.write(
        "**Reported Accuracy:** 97.64%"
    )

    st.markdown("---")

    st.subheader(
        "Detection Categories"
    )

    st.success(
        "SAFE — Email classified as legitimate."
    )

    st.warning(
        "SPAM — Email classified as unwanted or suspicious."
    )

    st.error(
        "PHISHING — Email classified as potentially deceptive."
    )

    st.markdown("---")

    st.subheader(
        "Model Performance"
    )

    st.write(
        "The model achieved approximately 97.64% accuracy during "
        "the reported evaluation. Performance on new emails may differ."
    )

    st.info(
        "A high confidence score does not guarantee that an email is safe. "
        "Always verify suspicious messages independently."
    )


# =====================================================
# FOOTER
# =====================================================

st.markdown("---")

st.caption(
    "🛡️ MailGuard AI | Intelligent Email Spam & Phishing Detection"
)
