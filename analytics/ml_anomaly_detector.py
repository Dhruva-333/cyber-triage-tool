import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

class MLAnomalyDetector:
    """
    Unsupervised ML Anomaly Detection Engine powered by Scikit-Learn IsolationForest.
    Extracts text-based TF-IDF features and numerical event metrics to output a normalized anomaly score (0 to 1).
    """

    def __init__(self, contamination=0.15, random_state=42):
        self.contamination = contamination
        self.random_state = random_state

    def detect_auth_anomalies(self, df):
        """Calculates ML anomaly scores for authentication logs."""
        if df.empty:
            df["anomaly_score"] = 0.0
            return df

        df = df.copy()
        
        # Prepare text representation of log events
        text_corpus = (
            df["user"].astype(str) + " " +
            df["source_ip"].astype(str) + " " +
            df["service"].astype(str) + " " +
            df["event_type"].astype(str) + " " +
            df["status"].astype(str)
        ).tolist()

        # Extract TF-IDF features
        vectorizer = TfidfVectorizer(max_features=50, stop_words="english")
        try:
            X_text = vectorizer.fit_transform(text_corpus).toarray()
        except ValueError:
            df["anomaly_score"] = 0.1
            return df

        # Train Isolation Forest model
        iso_forest = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100
        )
        
        # Fit model on features & get decision function anomaly scores
        iso_forest.fit(X_text)
        dec_scores = iso_forest.decision_function(X_text)

        # Normalize score to range [0.0, 1.0] where 1.0 is extremely anomalous
        min_s, max_s = dec_scores.min(), dec_scores.max()
        if max_s - min_s > 0:
            norm_scores = 1.0 - ((dec_scores - min_s) / (max_s - min_s))
        else:
            norm_scores = np.zeros(len(df))

        df["anomaly_score"] = np.round(norm_scores, 3)
        return df

    def detect_browser_anomalies(self, df):
        """Calculates ML anomaly scores for web browser history."""
        if df.empty:
            df["anomaly_score"] = 0.0
            return df

        df = df.copy()

        # Text features from domain, title, and category
        text_corpus = (
            df["domain"].astype(str) + " " +
            df["title"].astype(str) + " " +
            df["category"].astype(str)
        ).tolist()

        vectorizer = TfidfVectorizer(max_features=50, stop_words="english")
        try:
            X_text = vectorizer.fit_transform(text_corpus).toarray()
        except ValueError:
            df["anomaly_score"] = 0.1
            return df

        # Add numerical visit count feature
        visit_counts = df["visit_count"].fillna(1).values.reshape(-1, 1)
        X = np.hstack((X_text, visit_counts))

        iso_forest = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100
        )

        # Fit model on features & get decision function anomaly scores
        iso_forest.fit(X)
        dec_scores = iso_forest.decision_function(X)

        min_s, max_s = dec_scores.min(), dec_scores.max()
        if max_s - min_s > 0:
            norm_scores = 1.0 - ((dec_scores - min_s) / (max_s - min_s))
        else:
            norm_scores = np.zeros(len(df))

        df["anomaly_score"] = np.round(norm_scores, 3)
        return df
