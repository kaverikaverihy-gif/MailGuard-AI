
import re
import ipaddress
from urllib.parse import urlparse


URL_PATTERN = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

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
    "social security number",
]

PAYMENT_PHRASES = [
    "send money",
    "transfer money",
    "make a payment immediately",
    "pay now to avoid",
    "claim your reward",
    "you have won",
    "prize money",
]

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
}


def extract_urls(text):
    """Extract links without opening them."""
    found = re.findall(URL_PATTERN, text or "", flags=re.IGNORECASE)

    urls = []

    for url in found:
        url = url.rstrip(".,;:!?)\"]}")

        if url not in urls:
            urls.append(url)

    return urls


def inspect_url(url):
    """Check a URL for common warning signs without visiting it."""
    findings = []

    try:
        normalized = url if url.lower().startswith(
            ("http://", "https://")
        ) else "http://" + url

        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower()

        if not hostname:
            return {
                "url": url,
                "findings": ["Could not identify the web address"]
            }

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
            findings.append("Contains an internationalized domain encoding")

        if hostname in SHORTENED_DOMAINS:
            findings.append("Uses a shortened URL that hides the destination")

        if len(hostname) > 70:
            findings.append("Has an unusually long domain name")

        if hostname.count(".") >= 4:
            findings.append("Contains many domain sublevels")

        if any(word in parsed.path.lower() for word in [
            "login", "verify", "password", "account", "secure"
        ]):
            findings.append("URL path contains login or verification-related words")

        if not findings:
            findings.append("No obvious URL warning signs found")

    except Exception:
        findings.append("Could not fully inspect this URL")

    return {
        "url": url,
        "findings": findings
    }


def analyze_email(email_text):
    """Return rule-based warning signs found in an email."""
    text = str(email_text or "")
    lower_text = text.lower()

    reasons = []

    # Check urgency-related wording
    for phrase in URGENT_PHRASES:
        if phrase in lower_text:
            reasons.append(
                f"Urgency warning: Contains the phrase '{phrase}'."
            )

    # Check credential-related wording
    for phrase in CREDENTIAL_PHRASES:
        if phrase in lower_text:
            reasons.append(
                f"Sensitive information request: Contains '{phrase}'."
            )

    # Check payment and reward wording
    for phrase in PAYMENT_PHRASES:
        if phrase in lower_text:
            reasons.append(
                f"Payment or reward warning: Contains '{phrase}'."
            )

    # Extract and inspect URLs
    urls = extract_urls(text)
    url_results = []

    for url in urls:
        result = inspect_url(url)
        url_results.append(result)

        for finding in result["findings"]:
            if finding != "No obvious URL warning signs found":
                reasons.append(
                    f"Link warning in {url}: {finding}."
                )

    if not urls:
        link_message = "No URLs were found in this email."
    else:
        link_message = f"Found {len(urls)} URL(s)."

    # Determine an indicator level, not a verified phishing verdict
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
        "link_message": link_message,
        "warning_count": len([
            reason for reason in reasons
            if not reason.startswith("No warning signs")
        ])
    }
