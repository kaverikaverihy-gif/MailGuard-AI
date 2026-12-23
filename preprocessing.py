
import pandas as pd
import re
from pathlib import Path

print("Starting email preprocessing...")

# Load dataset
df = pd.read_csv("dataset/df.csv")

# Display columns
print("Available columns:", df.columns.tolist())

# Clean text function
def clean_text(text):
    text = str(text).lower()
    text = re.sub(r'http\S+|www\S+', ' URL ', text)
    text = re.sub(r'\S+@\S+', ' EMAIL ', text)
    text = re.sub(r'[^a-zA-Z\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()

# IMPORTANT:
# Update these two names after checking your CSV columns.
TEXT_COLUMN = "text"
LABEL_COLUMN = "label"

if TEXT_COLUMN not in df.columns or LABEL_COLUMN not in df.columns:
    raise ValueError(
        "Column names do not match. Check your CSV columns."
    )

# Remove missing values
df = df.dropna(subset=[TEXT_COLUMN, LABEL_COLUMN])

# Clean email text
df["cleaned_text"] = df[TEXT_COLUMN].apply(clean_text)

# Remove empty emails
df = df[df["cleaned_text"] != ""]

# Save processed dataset
Path("dataset").mkdir(exist_ok=True)

df.to_csv(
    "dataset/processed_emails.csv",
    index=False
)

print("\nPreprocessing completed!")
print("Total emails:", len(df))
print("\nLabel distribution:")
print(df[LABEL_COLUMN].value_counts())
print("\nSaved: dataset/processed_emails.csv")
