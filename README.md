# 🛡️ MailGuard AI

### Intelligent Email Spam & Phishing Detection System

MailGuard AI is a machine-learning-based email security application developed using Python and Streamlit. It helps identify Safe, Spam, and Phishing emails.

## Features

- Gmail inbox scanning
- Email spam and phishing detection
- Manual email checking
- Phishing analysis
- URL security checker
- Security alerts
- PDF security reports
- Email search and filters
- Model analytics
- Email scan history

## Technologies Used

- Python
- Streamlit
- Scikit-learn
- Pandas
- TF-IDF
- Logistic Regression
- Gmail API
- Plotly
- ReportLab

## Project Structure

```text
MailGuard-AI/
├── app.py
├── detector.py
├── gmail_auth.py
├── gmail_reader.py
├── gmail_integration.py
├── preprocessing.py
├── features/
├── models/
└── requirements.txt
```

## Installation

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure Gmail API OAuth credentials locally. Never publish credentials or tokens.

Run the application:

```bash
streamlit run app.py
```

## Security

MailGuard AI uses Gmail read-only access for inbox scanning. Keep credentials, access tokens, and personal email data private.

## Author

P Kaveri
