
import json
import os
import streamlit as st


ALERT_FILE = "security_alerts.json"


def load_alerts():
    if not os.path.exists(ALERT_FILE):
        return []

    try:
        with open(ALERT_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)
            return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_alerts(alerts):
    with open(ALERT_FILE, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)


def create_alerts(history):
    alerts = load_alerts()
    known_ids = {item.get("alert_id") for item in alerts}

    for record in history:
        label = str(record.get("label", "")).upper()

        if label not in ("SPAM", "PHISHING"):
            continue

        alert_id = (
            str(record.get("email_id") or "")
            or "|".join([
                str(record.get("subject", "")),
                str(record.get("sender", "")),
                str(record.get("checked_at", ""))
            ])
        )

        if alert_id in known_ids:
            continue

        alerts.insert(0, {
            "alert_id": alert_id,
            "subject": record.get("subject", "No Subject"),
            "sender": record.get("sender", "Unknown"),
            "label": label,
            "checked_at": record.get("checked_at", "Not available"),
            "reviewed": False
        })

        known_ids.add(alert_id)

    save_alerts(alerts)
    return alerts


def render_security_alerts(history):
    st.title("🔔 Security Alerts")
    st.write("Review emails classified as spam or potential phishing.")

    alerts = create_alerts(history)

    if not alerts:
        st.success("No security alerts are available.")
        return

    pending = sum(not item.get("reviewed", False) for item in alerts)

    col1, col2 = st.columns(2)
    col1.metric("Total Alerts", len(alerts))
    col2.metric("Pending Review", pending)

    st.markdown("---")

    for index, alert in enumerate(alerts):
        status = "Reviewed" if alert.get("reviewed") else "Pending"

        with st.expander(
            f"{alert['label']} — {alert['subject']} ({status})"
        ):
            st.write("**Sender:**", alert["sender"])
            st.write("**Checked:**", alert["checked_at"])

            if alert["label"] == "PHISHING":
                st.error("Potential phishing email detected.")
            else:
                st.warning("Email classified as spam.")

            if not alert.get("reviewed", False):
                if st.button(
                    "Mark as Reviewed",
                    key=f"review_alert_{index}"
                ):
                    alerts[index]["reviewed"] = True
                    save_alerts(alerts)
                    st.rerun()
