import os
import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from config import Config
from core.dataset_loader import FEATURE_COLUMNS

class FeatureTransformer:
    def __init__(self, scaler_path=None):
        self.scaler_path = scaler_path or os.path.join(Config.MODEL_DIR, "scaler.joblib")
        self.scaler = None
        self.feature_columns = FEATURE_COLUMNS
        self.load_scaler()

    def fit_and_save(self, df):
        """Fits a StandardScaler on training dataframe feature columns and saves to disk."""
        os.makedirs(Config.MODEL_DIR, exist_ok=True)
        X = df[self.feature_columns].values
        # Replace Inf and NaN
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        self.scaler = StandardScaler()
        self.scaler.fit(X)
        joblib.dump(self.scaler, self.scaler_path)
        print(f"[+] Fitted and saved StandardScaler to {self.scaler_path}")
        return self.scaler

    def load_scaler(self):
        """Loads fitted scaler if present on disk."""
        if os.path.exists(self.scaler_path):
            try:
                self.scaler = joblib.load(self.scaler_path)
            except Exception as e:
                print(f"[!] Warning: Could not load scaler from {self.scaler_path}: {e}")
                self.scaler = None

    def transform_dict(self, flow_dict):
        """
        Transforms a raw dictionary of flow features into a 2D numpy array ready for model inference
        using direct vectorized scaling for maximum real-time efficiency.
        """
        raw_vals = [float(flow_dict.get(col, 0.0) or 0.0) for col in self.feature_columns]
        arr = np.array([raw_vals], dtype=np.float32)
        arr = np.nan_to_num(arr, nan=0.0, posinf=1e6, neginf=-1e6)
        
        if self.scaler is not None and hasattr(self.scaler, "mean_") and hasattr(self.scaler, "scale_"):
            return (arr - self.scaler.mean_) / self.scaler.scale_
        elif self.scaler is not None:
            return self.scaler.transform(arr)
        return arr

    def transform_df(self, df):
        """Transforms a DataFrame of flow features."""
        X = df[self.feature_columns].values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        if self.scaler is not None:
            return self.scaler.transform(X)
        return X
