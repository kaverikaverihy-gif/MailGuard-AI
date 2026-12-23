
import joblib
import re
from pathlib import Path

# Load trained model
MODEL_PATH = "models/email_model.pkl"
VECTORIZER_PATH = "models/tfidf_vectorizer.pkl"

if not Path(MODEL_PATH).exists():
    raise FileNotFoundError(
        "Model not found. Run train_model.py first."
    )

if not Path(VECTORIZER_PATH).exists():
    raise FileNotFoundError(
        "Vectorizer not found. Run train_model.py first."
    )

model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)


# Clean email text
def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"http\S+|www\S+", " URL ", text)
    text = re.sub(r"\S+@\S+", " EMAIL ", text)
    text = re.sub(r"[^a-zA-Z\s]", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# Predict email category
def predict_email(email_text):

    cleaned_email = clean_text(email_text)

    email_vector = vectorizer.transform([cleaned_email])

    prediction = model.predict(email_vector)[0]

    probabilities = model.predict_proba(email_vector)[0]

    confidence = max(probabilities) * 100

    results = {
        "prediction": prediction,
        "confidence": round(confidence, 2),
        "probabilities": {
            category: round(probability * 100, 2)
            for category, probability
            in zip(model.classes_, probabilities)
        }
    }

    return results


# Manual testing
if __name__ == "__main__":

    print("\nEMAIL SPAM AND PHISHING DETECTOR")

    email = input("\nEnter email text: ")

    result = predict_email(email)

    print("\n========== RESULT ==========")
    print("Category:", result["prediction"])
    print("Confidence:", result["confidence"], "%")

    print("\nCategory probabilities:")

    for category, probability in result["probabilities"].items():
        print(category, ":", probability, "%")
