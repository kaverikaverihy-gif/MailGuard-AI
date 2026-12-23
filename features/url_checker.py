
import re
import ipaddress
from urllib.parse import urlparse


SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at", "rb.gy"
}


def extract_urls(text):
    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
    urls = re.findall(pattern, str(text or ""), re.IGNORECASE)

    cleaned = []
    for url in urls:
        url = url.rstrip(".,;:!?)\"]}")
        if url not in cleaned:
            cleaned.append(url)

    return cleaned


def inspect_url(url):
    findings = []

    try:
        normalized = (
            url if url.lower().startswith(("http://", "https://"))
            else "http://" + url
        )

        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower()

        if not hostname:
            return ["Invalid or unrecognized URL"]

        if parsed.scheme.lower() == "http":
            findings.append("Uses an unencrypted HTTP connection")

        if "@" in parsed.netloc:
            findings.append("Contains an @ symbol in the web address")

        try:
            ipaddress.ip_address(hostname)
            findings.append("Uses an IP address instead of a domain name")
        except ValueError:
            pass

        if hostname.startswith("xn--") or ".xn--" in hostname:
            findings.append("Contains internationalized domain encoding")

        if hostname in SHORTENED_DOMAINS:
            findings.append("Uses a shortened URL")

        if len(hostname) > 70:
            findings.append("Has an unusually long domain name")

        if hostname.count(".") >= 4:
            findings.append("Contains many domain sublevels")

        if not findings:
            findings.append("No obvious warning signs found")

    except Exception:
        findings.append("Could not inspect this URL")

    return findings


def render_url_checker():
    import streamlit as st

    st.title("🔗 URL Security Checker")
    st.write("Check suspicious links without opening them.")

    url = st.text_input(
        "Enter a URL",
        placeholder="https://example.com"
    )

    email_text = st.text_area(
        "Or paste email content to extract its URLs",
        height=150
    )

    if st.button("Check URL Security"):
        urls = []

        if url.strip():
            urls.append(url.strip())

        urls.extend(extract_urls(email_text))

        urls = list(dict.fromkeys(urls))

        if not urls:
            st.warning("Please enter a URL or paste email content.")
            return

        for item in urls:
            findings = inspect_url(item)

            with st.expander(item, expanded=True):
                for finding in findings:
                    if finding == "No obvious warning signs found":
                        st.success(finding)
                    else:
                        st.warning(finding)

        st.info(
            "This checker uses basic URL patterns. "
            "It cannot guarantee that a link is safe or malicious."
        )
