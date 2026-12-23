
from io import BytesIO
from datetime import datetime

import streamlit as st
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def create_pdf_report(history):
    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=35
    )

    styles = getSampleStyleSheet()
    elements = []

    elements.append(
        Paragraph("MailGuard AI - Email Security Report", styles["Title"])
    )

    elements.append(Spacer(1, 12))

    elements.append(
        Paragraph(
            "Generated: " + datetime.now().strftime("%d-%m-%Y %I:%M %p"),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 15))

    total = len(history)
    safe = sum(x.get("label") == "SAFE" for x in history)
    spam = sum(x.get("label") == "SPAM" for x in history)
    phishing = sum(x.get("label") == "PHISHING" for x in history)

    summary = [
        ["Metric", "Count"],
        ["Total Emails Checked", str(total)],
        ["Safe Emails", str(safe)],
        ["Spam Emails", str(spam)],
        ["Potential Phishing Emails", str(phishing)]
    ]

    summary_table = Table(summary, colWidths=[280, 150])

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#493477")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph("Email Detection History", styles["Heading2"])
    )

    rows = [["Subject", "Sender", "Label", "Confidence"]]

    for item in history[:100]:
        rows.append([
            str(item.get("subject", ""))[:45],
            str(item.get("sender", ""))[:35],
            str(item.get("label", "")),
            str(item.get("confidence", ""))
        ])

    history_table = Table(
        rows,
        repeatRows=1,
        colWidths=[155, 140, 75, 75]
    )

    history_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#493477")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    elements.append(history_table)

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Disclaimer: Automated classifications are predictions, "
            "not proof that an email is safe or malicious.",
            styles["Italic"]
        )
    )

    document.build(elements)
    buffer.seek(0)

    return buffer.getvalue()


def render_pdf_reports(history):
    st.title("📄 PDF Security Reports")

    st.write(
        "Generate a PDF report from your saved email detection history."
    )

    if not history:
        st.info("No detection history is available to create a report.")
        return

    st.metric("Available Email Records", len(history))

    if st.button("Generate PDF Report"):
        try:
            pdf_data = create_pdf_report(history)

            st.download_button(
                "⬇️ Download MailGuard Security Report",
                data=pdf_data,
                file_name="MailGuard_Security_Report.pdf",
                mime="application/pdf"
            )

            st.success("Your PDF report is ready.")

        except Exception as error:
            st.error(f"Could not generate PDF: {error}")
