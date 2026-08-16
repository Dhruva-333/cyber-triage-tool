import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from typing import Tuple

class AnomalyDetector:
    """Unsupervised Isolation Forest Anomaly Detection Engine for Forensic Logs."""

    def __init__(self, contamination: float = 0.1):
        self.model = IsolationForest(contamination=contamination, random_state=42)

    def fit_predict(self, features_df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """Fit Isolation Forest and predict anomaly scores (-1 = Anomaly, 1 = Normal)."""
        if features_df.empty or len(features_df) < 2:
            return np.array([1]), np.array([0.0])

        X = features_df.fillna(0).values
        predictions = self.model.fit_predict(X)
        scores = self.model.decision_function(X) # Higher = more normal, lower = anomalous

        # Normalize score into anomaly probability [0, 1]
        norm_scores = (scores.max() - scores) / (scores.max() - scores.min() + 1e-6)
        return predictions, norm_scores
