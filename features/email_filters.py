
import pandas as pd
import streamlit as st


def render_email_filters(scan_results, history):
    st.title("📨 Email Search & Filters")

    st.write(
        "Search your scanned emails and saved detection history."
    )

    source = st.radio(
        "Select records",
        ["Latest Gmail Scan", "Saved History"],
        horizontal=True
    )

    records = scan_results if source == "Latest Gmail Scan" else history

    if not records:
        st.info("No records are available. Scan Gmail or check an email first.")
        return

    df = pd.DataFrame(records)

    search = st.text_input(
        "Search by sender or subject",
        placeholder="Enter sender or subject"
    )

    labels = sorted(
        df["label"].dropna().astype(str).unique().tolist()
    ) if "label" in df.columns else []

    selected_labels = st.multiselect(
        "Filter by classification",
        labels,
        default=labels
    )

    filtered = df.copy()

    if search.strip():
        search_lower = search.lower()

        subject = (
            filtered["subject"].fillna("").astype(str)
            if "subject" in filtered.columns
            else pd.Series("", index=filtered.index)
        )

        sender = (
            filtered["sender"].fillna("").astype(str)
            if "sender" in filtered.columns
            else pd.Series("", index=filtered.index)
        )

        filtered = filtered[
            subject.str.lower().str.contains(search_lower, regex=False)
            | sender.str.lower().str.contains(search_lower, regex=False)
        ]

    if "label" in filtered.columns:
        filtered = filtered[
            filtered["label"].astype(str).isin(selected_labels)
        ]

    st.markdown("---")

    st.metric("Matching Emails", len(filtered))

    display_columns = [
        column for column in [
            "subject", "sender", "label",
            "confidence", "checked_at", "date"
        ]
        if column in filtered.columns
    ]

    if filtered.empty:
        st.warning("No emails match your search.")
    else:
        st.dataframe(
            filtered[display_columns],
            use_container_width=True,
            hide_index=True
        )

        csv_data = filtered[display_columns].to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "Download Filtered Emails as CSV",
            data=csv_data,
            file_name="filtered_emails.csv",
            mime="text/csv"
        )
