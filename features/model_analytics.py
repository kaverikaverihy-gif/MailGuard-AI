
import pandas as pd
import streamlit as st
import plotly.express as px

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from gmail_integration import model, vectorizer


def render_model_analytics():
    st.title("🤖 Model Analytics")

    st.write(
        "Evaluate the trained email model using labelled test data."
    )

    st.info(
        "Upload a CSV with two columns: text and label. "
        "The label column must contain the actual correct classifications."
    )

    uploaded_file = st.file_uploader(
        "Upload held-out test dataset",
        type=["csv"],
        key="analytics_test_csv"
    )

    if uploaded_file is None:
        st.warning(
            "Upload a test CSV to calculate genuine model performance metrics."
        )
        st.write("Required columns:")
        st.code("text,label")
        st.write("Example:")
        st.code(
            "text,label\n"
            "\"Congratulations, you won a prize\",SPAM\n"
            "\"Meeting scheduled for tomorrow\",SAFE"
        )
        return

    try:
        df = pd.read_csv(uploaded_file)

        required_columns = {"text", "label"}

        if not required_columns.issubset(df.columns):
            st.error("CSV must contain both 'text' and 'label' columns.")
            return

        df = df.dropna(subset=["text", "label"]).copy()

        if df.empty:
            st.error("The uploaded CSV has no usable labelled rows.")
            return

        actual = df["label"].astype(str).str.strip().str.upper()
        valid_labels = {"SAFE", "SPAM", "PHISHING"}

        if not set(actual.unique()).issubset(valid_labels):
            st.error(
                "Labels must be SAFE, SPAM or PHISHING. "
                "Check the label values in your CSV."
            )
            return

        if actual.nunique() < 2:
            st.error(
                "The test dataset must contain at least two different labels."
            )
            return

        transformed = vectorizer.transform(
            df["text"].astype(str).tolist()
        )

        predicted = pd.Series(
            model.predict(transformed)
        ).astype(str).str.strip().str.upper()

        if not set(predicted.unique()).issubset(valid_labels):
            st.error(
                "The model output labels do not match SAFE, SPAM and PHISHING."
            )
            return

        accuracy = accuracy_score(actual, predicted)
        precision = precision_score(
            actual, predicted, average="macro", zero_division=0
        )
        recall = recall_score(
            actual, predicted, average="macro", zero_division=0
        )
        f1 = f1_score(
            actual, predicted, average="macro", zero_division=0
        )

        st.success(
            f"Evaluation completed on {len(df)} labelled test emails."
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Accuracy", f"{accuracy * 100:.2f}%")
        c2.metric("Precision", f"{precision * 100:.2f}%")
        c3.metric("Recall", f"{recall * 100:.2f}%")
        c4.metric("F1-Score", f"{f1 * 100:.2f}%")

        labels = ["SAFE", "SPAM", "PHISHING"]

        matrix = confusion_matrix(
            actual,
            predicted,
            labels=labels
        )

        matrix_df = pd.DataFrame(
            matrix,
            index=labels,
            columns=labels
        )

        st.subheader("Confusion Matrix")

        fig = px.imshow(
            matrix_df,
            text_auto=True,
            labels={
                "x": "Predicted Label",
                "y": "Actual Label",
                "color": "Number of Emails"
            },
            title="Actual vs Predicted Email Classifications",
            color_continuous_scale="Purples"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Classification Report")

        report = classification_report(
            actual,
            predicted,
            labels=labels,
            zero_division=0,
            output_dict=True
        )

        report_df = pd.DataFrame(report).transpose()

        st.dataframe(
            report_df.round(3),
            use_container_width=True
        )

    except Exception as error:
        st.error(f"Model evaluation failed: {error}")
