import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report

# Load dataset
data = pd.read_csv("phishing_emails.csv", encoding="latin-1")

# Keep only first two columns
data = data.iloc[:, :2]
data.columns = ["label", "text"]

# Clean data
data = data.dropna()

# Normalize labels
data["label"] = data["label"].astype(str).str.lower()

# Convert labels to binary
data["label"] = data["label"].apply(
    lambda x: 1 if x in ["spam", "phishing", "1"] else 0
)

# Features and target
X = data["text"]
y = data["label"]

# Convert text to numbers
vectorizer = TfidfVectorizer(
    stop_words="english",
    max_features=5000,
    ngram_range=(1, 2)
)

X = vectorizer.fit_transform(X)

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# Model (IMPORTANT FIX: balanced class weights)
model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced"
)

# Train model
model.fit(X_train, y_train)

# Predict
pred = model.predict(X_test)

# Evaluation
print("\nModel Performance:\n")
print("Accuracy:", accuracy_score(y_test, pred))
print("\nClassification Report:\n")
print(classification_report(y_test, pred))

# Save model
os.makedirs("model", exist_ok=True)
joblib.dump(model, "model/phishing_model.pkl")
joblib.dump(vectorizer, "model/vectorizer.pkl")

print("\nModel saved successfully.")