import os
import joblib
import numpy as np
from sklearn.preprocessing import StandardScaler
from config import Config
from core.dataset_loader import FEATURE_COLUMNS


class FeatureTransformer:
    """
    Standardizes the locked 25-feature live/training vector.
    Scaler is fitted strictly on training partitions only (never full datasets) to prevent leakage.
    """

    def __init__(self, scaler_path=None):
        self.scaler_path = scaler_path or os.path.join(Config.MODEL_DIR, "scaler.joblib")
        self.scaler = None
        self.feature_columns = list(FEATURE_COLUMNS)
        self.load_scaler()

    @staticmethod
    def _sanitize(arr):
        """Replaces NaN and +/-Inf with 0.0 consistently across offline and live pipelines."""
        return np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)

    def fit_and_save_array(self, X_train):
        """Fits a StandardScaler strictly on the training feature matrix X_train and saves to disk."""
        os.makedirs(Config.MODEL_DIR, exist_ok=True)
        X_clean = self._sanitize(np.asarray(X_train, dtype=np.float64))
        if X_clean.shape[1] != len(self.feature_columns):
            raise ValueError(
                f"Expected {len(self.feature_columns)} features, got {X_clean.shape[1]}"
            )
        self.scaler = StandardScaler()
        self.scaler.fit(X_clean)
        joblib.dump(self.scaler, self.scaler_path)
        print(f"[+] Fitted and saved StandardScaler ({X_clean.shape[1]} features) to {self.scaler_path}")
        return self.scaler

    def fit_and_save(self, df_train):
        """Fits a StandardScaler strictly on a training DataFrame and saves to disk."""
        return self.fit_and_save_array(df_train[self.feature_columns].to_numpy(dtype=np.float64))

    def load_scaler(self):
        """Loads fitted scaler if present and compatible with the current feature schema."""
        if os.path.exists(self.scaler_path):
            try:
                loaded = joblib.load(self.scaler_path)
                expected = len(self.feature_columns)
                actual = getattr(loaded, "n_features_in_", None)
                if actual is not None and actual != expected:
                    print(
                        f"[!] Warning: Scaler at {self.scaler_path} expects {actual} features, "
                        f"but current schema has {expected}. Retraining required."
                    )
                    self.scaler = None
                else:
                    self.scaler = loaded
            except Exception as e:
                print(f"[!] Warning: Could not load scaler from {self.scaler_path}: {e}")
                self.scaler = None

    def transform_dict(self, flow_dict):
        """
        Transforms a raw dictionary of flow features into a 2D numpy array ready for model inference
        using direct vectorized scaling for real-time efficiency.
        """
        raw_vals = [float(flow_dict.get(col, 0.0) or 0.0) for col in self.feature_columns]
        arr = self._sanitize(np.array([raw_vals], dtype=np.float64))

        if self.scaler is not None and hasattr(self.scaler, "mean_") and hasattr(self.scaler, "scale_"):
            return (arr - self.scaler.mean_) / self.scaler.scale_
        elif self.scaler is not None:
            return self.scaler.transform(arr)
        return arr

    def transform_array(self, X):
        """Transforms a 2D numpy feature matrix."""
        X_clean = self._sanitize(np.asarray(X, dtype=np.float64))
        if self.scaler is not None:
            return self.scaler.transform(X_clean)
        return X_clean

    def transform_df(self, df):
        """Transforms a DataFrame of flow features."""
        return self.transform_array(df[self.feature_columns].to_numpy(dtype=np.float64))
