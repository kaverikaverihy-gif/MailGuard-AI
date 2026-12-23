
import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

print("Loading processed dataset...")

df = pd.read_csv("dataset/processed_emails.csv")

# Check required columns
print("Columns:", df.columns.tolist())

# Remove missing records
df = df.dropna(subset=["cleaned_text", "label"])

# Convert labels into readable categories
label_mapping = {
    0: "Safe",
    1: "Phishing",
    2: "Spam"
}

df["category"] = df["label"].map(label_mapping)
df = df.dropna(subset=["category"])

X = df["cleaned_text"].astype(str)
y = df["category"]

print("\nCategory distribution:")
print(y.value_counts())

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining TF-IDF vectorizer...")

vectorizer = TfidfVectorizer(
    max_features=50000,
    ngram_range=(1, 2),
    min_df=2,
    sublinear_tf=True
)

X_train_tfidf = vectorizer.fit_transform(X_train)
X_test_tfidf = vectorizer.transform(X_test)

print("\nTraining Logistic Regression model...")

model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced"
)

model.fit(X_train_tfidf, y_train)

# Predictions
predictions = model.predict(X_test_tfidf)

# Evaluation
accuracy = accuracy_score(y_test, predictions)

print("\n========== MODEL RESULTS ==========")

print("Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        labels=["Safe", "Spam", "Phishing"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        y_test,
        predictions,
        labels=["Safe", "Spam", "Phishing"]
    )
)

# Save model and vectorizer
os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/email_model.pkl")
joblib.dump(vectorizer, "models/tfidf_vectorizer.pkl")

print("\nModel training completed!")
print("Model saved successfully!")
