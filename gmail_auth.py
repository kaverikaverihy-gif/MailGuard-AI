
import os
import shutil

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CREDENTIALS_FILE = os.path.join(BASE_DIR, "credentials.json")
TOKEN_FILE = os.path.join(BASE_DIR, "token.json")
BACKUP_FILE = os.path.join(BASE_DIR, "token_backup.json")

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]


def connect_gmail(force_login=False):
    creds = None

    if force_login and os.path.exists(TOKEN_FILE):
        shutil.copy2(TOKEN_FILE, BACKUP_FILE)
        os.remove(TOKEN_FILE)

    if os.path.exists(TOKEN_FILE):
        creds = Credentials.from_authorized_user_file(
            TOKEN_FILE, SCOPES
        )

    if creds and creds.expired and creds.refresh_token:
        creds.refresh(Request())

    if not creds or not creds.valid:
        if not os.path.exists(CREDENTIALS_FILE):
            raise FileNotFoundError(
                "credentials.json is missing from the project folder."
            )

        flow = InstalledAppFlow.from_client_secrets_file(
            CREDENTIALS_FILE, SCOPES
        )

        if force_login:
            creds = flow.run_local_server(
                port=0,
                prompt="select_account"
            )
        else:
            creds = flow.run_local_server(port=0)

        with open(TOKEN_FILE, "w", encoding="utf-8") as token:
            token.write(creds.to_json())

    service = build(
        "gmail",
        "v1",
        credentials=creds,
        cache_discovery=False
    )

    return service


def get_gmail_address(service):
    profile = service.users().getProfile(
        userId="me"
    ).execute()

    return profile.get("emailAddress", "Unknown")
