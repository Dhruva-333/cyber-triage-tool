import os
import io
import pickle
import pandas as pd
import numpy as np

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cyber_model.pkl")

class CyberPredictor:
    """Predicts threat levels, scores, and risk classifications using the trained Random Forest model (cyber_model.pkl)."""

    def __init__(self, model_path=MODEL_PATH):
        self.model_path = model_path
        self.model = self._load_or_train_model()

    def _load_or_train_model(self):
        if not os.path.exists(self.model_path):
            print("cyber_model.pkl not found. Training model now...")
            from train_model import train_and_save_model
            train_and_save_model()

        with open(self.model_path, "rb") as f:
            model = pickle.load(f)
        return model

    def predict(self, input_data):
        """
        Accepts CSV filepath, CSV string, or DataFrame input and predicts threat parameters.
        Returns a DataFrame with 'Prediction', 'Threat Score', and 'Risk Level'.
        """
        if isinstance(input_data, str):
            if os.path.exists(input_data):
                df = pd.read_csv(input_data)
            else:
                df = pd.read_csv(io.StringIO(input_data))
        elif isinstance(input_data, pd.DataFrame):
            df = input_data.copy()
        else:
            raise ValueError("Input data must be a filepath, CSV string, or pandas DataFrame.")

        if df.empty:
            df["Prediction"] = "Normal"
            df["Threat Score"] = 0.0
            df["Risk Level"] = "LOW"
            return df

        # Prepare text representation if raw_log column is missing
        if "raw_log" not in df.columns:
            raw_text = []
            for _, row in df.iterrows():
                parts = []
                for col in ["user", "service", "status", "source_ip", "event_type", "summary", "raw_message"]:
                    if col in row and pd.notna(row[col]):
                        parts.append(f"{col}: {row[col]}")
                raw_text.append(" | ".join(parts) if parts else str(row.to_dict()))
            df["raw_log"] = raw_text

        # Predict classes and class probabilities
        predictions = self.model.predict(df["raw_log"])
        
        # Get probability of 'Suspicious' class
        classes = list(self.model.classes_)
        suspicious_idx = classes.index("Suspicious") if "Suspicious" in classes else 1
        probabilities = self.model.predict_proba(df["raw_log"])
        
        suspicious_prob = probabilities[:, suspicious_idx]
        threat_scores = np.round(suspicious_prob * 100.0, 1)

        df["Prediction"] = predictions
        df["Threat Score"] = threat_scores
        df["Risk Level"] = [self._calculate_risk_level(score) for score in threat_scores]

        return df

    def _calculate_risk_level(self, score):
        if score >= 80.0:
            return "CRITICAL"
        elif score >= 60.0:
            return "HIGH"
        elif score >= 35.0:
            return "MEDIUM"
        else:
            return "LOW"

if __name__ == "__main__":
    predictor = CyberPredictor()
    sample_df = pd.DataFrame([
        {"user": "dhruva", "service": "sshd", "status": "SUCCESS", "source_ip": "192.168.1.50"},
        {"user": "root", "service": "sshd", "status": "FAILURE", "source_ip": "185.220.101.5"}
    ])
    result = predictor.predict(sample_df)
    print(result[["Prediction", "Threat Score", "Risk Level"]])
