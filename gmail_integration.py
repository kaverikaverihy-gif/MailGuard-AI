
import joblib
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_PATH = MODEL_DIR / "email_model.pkl"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.pkl"


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Model not found: {MODEL_PATH}"
        )

    if not VECTORIZER_PATH.exists():
        raise FileNotFoundError(
            f"Vectorizer not found: {VECTORIZER_PATH}"
        )

    model = joblib.load(MODEL_PATH)
    vectorizer = joblib.load(VECTORIZER_PATH)

    return model, vectorizer


model, vectorizer = load_model()


def classify_email(email_text):

    if not isinstance(email_text, str):
        email_text = str(email_text)

    if not email_text.strip():
        return {
            "label": "Unknown",
            "confidence": 0.0
        }

    transformed_text = vectorizer.transform([email_text])

    prediction = model.predict(transformed_text)[0]

    confidence = 0.0

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(
            transformed_text
        )[0]

        confidence = float(max(probabilities)) * 100

    return {
        "label": str(prediction),
        "confidence": round(confidence, 2)
    }
