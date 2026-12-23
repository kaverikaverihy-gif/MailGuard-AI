
import base64
from bs4 import BeautifulSoup
from googleapiclient.errors import HttpError


def decode_email_data(data):
    if not data:
        return ""

    try:
        data += "=" * (-len(data) % 4)
        decoded = base64.urlsafe_b64decode(data)
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return ""


def get_headers(headers):
    result = {}

    for header in headers:
        name = header.get("name", "").lower()
        value = header.get("value", "")
        result[name] = value

    return result


def extract_email_parts(payload):
    plain_text = []
    html_text = []

    def walk_parts(part):
        mime_type = part.get("mimeType", "")
        body_data = part.get("body", {}).get("data")

        if mime_type == "text/plain" and body_data:
            plain_text.append(decode_email_data(body_data))

        elif mime_type == "text/html" and body_data:
            html_text.append(decode_email_data(body_data))

        for child in part.get("parts", []):
            walk_parts(child)

    walk_parts(payload)

    # Prefer the plain-text version when available.
    if plain_text:
        return "\n\n".join(plain_text)

    # Convert HTML email into readable text.
    if html_text:
        soup = BeautifulSoup(
            "\n".join(html_text),
            "html.parser"
        )

        for element in soup([
            "style",
            "script",
            "head",
            "meta",
            "title",
            "noscript"
        ]):
            element.decompose()

        for element in soup.find_all(
            ["br", "p", "div", "tr", "li", "h1", "h2", "h3"]
        ):
            element.append("\n")

        text = soup.get_text(separator=" ", strip=True)

        return "\n".join(
            line.strip()
            for line in text.splitlines()
            if line.strip()
        )

    # Handle messages with a single body instead of multipart data.
    body_data = payload.get("body", {}).get("data")

    if body_data:
        return decode_email_data(body_data)

    return "No readable email content available."


def read_inbox(max_emails=10, service=None):

    if service is None:
        raise ValueError("Gmail service is not connected.")

    try:
        response = service.users().messages().list(
            userId="me",
            labelIds=["INBOX"],
            maxResults=max_emails
        ).execute()

        messages = response.get("messages", [])
        emails = []

        for message in messages:

            msg = service.users().messages().get(
                userId="me",
                id=message["id"],
                format="full"
            ).execute()

            payload = msg.get("payload", {})
            headers = get_headers(payload.get("headers", []))

            subject = headers.get("subject", "No Subject")
            sender = headers.get("from", "Unknown Sender")
            date = headers.get("date", "Not available")

            body = extract_email_parts(payload)

            emails.append({
                "id": message["id"],
                "subject": subject,
                "sender": sender,
                "date": date,
                "body": body,
                "snippet": msg.get("snippet", "")
            })

        return emails

    except HttpError as error:
        raise RuntimeError(f"Gmail API error: {error}")
