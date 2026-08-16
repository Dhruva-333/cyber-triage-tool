import os
import pandas as pd
import numpy as np
import pickle
import random
from datetime import datetime, timedelta

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score

DATASET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authentication_logs.csv")
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cyber_model.pkl")

def generate_synthetic_dataset(num_samples=1000):
    """Generates synthetic authentication logs dataset if authentication_logs.csv is missing."""
    print("Generating synthetic dataset: authentication_logs.csv...")
    base_time = datetime.now() - timedelta(days=7)
    
    users = ["admin", "root", "dhruva", "analyst", "guest", "oracle", "user_dev", "postgres"]
    normal_ips = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "192.168.1.50"]
    suspicious_ips = ["185.220.101.5", "45.33.32.156", "198.51.100.42", "203.0.113.88"]
    services = ["sshd", "sudo", "rdp", "systemd", "polkitd"]

    records = []
    for _ in range(num_samples):
        is_suspicious = random.random() < 0.25  # 25% suspicious logs

        if is_suspicious:
            user = random.choice(["root", "admin", "postgres", "guest"])
            ip = random.choice(suspicious_ips)
            service = random.choice(["sshd", "rdp", "sudo"])
            status = random.choice(["FAILURE", "FAILURE", "FAILURE", "SUCCESS"])
            hour = random.choice([0, 1, 2, 3, 4, 22, 23])
            failed_count = random.randint(3, 20)
            command = random.choice(["/bin/bash", "cat /etc/shadow", "chmod +x payload.sh", "nc -e /bin/sh", "none"])
            label = "Suspicious"
        else:
            user = random.choice(["dhruva", "analyst", "user_dev"])
            ip = random.choice(normal_ips)
            service = random.choice(["sshd", "sudo", "systemd"])
            status = "SUCCESS"
            hour = random.randint(8, 18)
            failed_count = random.randint(0, 1)
            command = random.choice(["apt update", "ls -l", "git status", "none"])
            label = "Normal"

        dt = base_time + timedelta(minutes=random.randint(0, 10000))
        dt = dt.replace(hour=hour)
        
        raw_text = f"User: {user} | Service: {service} | Status: {status} | IP: {ip} | Failures: {failed_count} | Command: {command}"

        records.append({
            "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S"),
            "user": user,
            "source_ip": ip,
            "service": service,
            "status": status,
            "failed_attempts": failed_count,
            "raw_log": raw_text,
            "target": label
        })

    df = pd.DataFrame(records)
    df.to_csv(DATASET_PATH, index=False)
    print(f"Dataset saved to {DATASET_PATH}")
    return df

def train_and_save_model():
    """Trains a Random Forest classifier on authentication logs and saves cyber_model.pkl."""
    if not os.path.exists(DATASET_PATH):
        df = generate_synthetic_dataset()
    else:
        df = pd.read_csv(DATASET_PATH)

    print(f"Loaded {len(df)} records from dataset.")

    # Prepare features and target label
    if "raw_log" not in df.columns:
        df["raw_log"] = (
            "User: " + df["user"].astype(str) +
            " | Service: " + df["service"].astype(str) +
            " | Status: " + df["status"].astype(str) +
            " | IP: " + df["source_ip"].astype(str) +
            " | Failures: " + df["failed_attempts"].astype(str)
        )

    X = df["raw_log"]
    y = df["target"]

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    # Scikit-learn Pipeline: TF-IDF Vectorizer + Random Forest Classifier
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(max_features=500, ngram_range=(1, 2))),
        ("rf", RandomForestClassifier(n_estimators=100, random_state=42, max_depth=15))
    ])

    print("Training Random Forest Classifier model...")
    pipeline.fit(X_train, y_train)

    # Evaluate Model
    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nModel Evaluation Accuracy: {acc * 100:.2f}%\n")
    print(classification_report(y_test, y_pred))

    # Save Model to cyber_model.pkl
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(pipeline, f)

    print(f"[SUCCESS] Trained model successfully saved to: {MODEL_PATH}")

if __name__ == "__main__":
    train_and_save_model()
