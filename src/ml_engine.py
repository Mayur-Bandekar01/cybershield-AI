from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

from src.config import (
    CATEGORICAL_COLS,
    FEATURE_COLS,
    MODEL_BUNDLE_PATH,
    NUMERIC_COLS,
)


class CyberShieldML:
    """Supervised RF (known attacks) + IsolationForest (zero-day) + SHAP TreeExplainer (XAI)."""

    def __init__(self):
        self.cat_encoder = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        self.scaler = StandardScaler()
        self.binary_clf = RandomForestClassifier(
            n_estimators=100, max_depth=16, class_weight="balanced", random_state=42, n_jobs=-1
        )
        self.multi_clf = RandomForestClassifier(
            n_estimators=100, max_depth=16, class_weight="balanced", random_state=42, n_jobs=-1
        )
        self.anomaly_detector = IsolationForest(
            n_estimators=100, contamination=0.04, random_state=42, n_jobs=-1
        )
        self.explainer = None
        self.is_loaded = False

    def _transform_df(self, df: pd.DataFrame, fit: bool = False) -> np.ndarray:
        work = df[FEATURE_COLS].copy()
        for col in CATEGORICAL_COLS:
            work[col] = work[col].fillna("unknown").astype(str)
        for col in NUMERIC_COLS:
            work[col] = (
                pd.to_numeric(work[col], errors="coerce")
                .replace([np.inf, -np.inf], np.nan)
                .fillna(0.0)
            )
        if fit:
            cat_enc = self.cat_encoder.fit_transform(work[CATEGORICAL_COLS])
            num_enc = self.scaler.fit_transform(work[NUMERIC_COLS])
        else:
            cat_enc = self.cat_encoder.transform(work[CATEGORICAL_COLS])
            num_enc = self.scaler.transform(work[NUMERIC_COLS])
        return np.hstack([cat_enc, num_enc])

    def train(self, train_df: pd.DataFrame, test_df: pd.DataFrame = None) -> Dict[str, Any]:
        X_train = self._transform_df(train_df, fit=True)
        y_bin = train_df["label"].astype(int).values
        y_cat = train_df["attack_cat"].astype(str).values

        self.binary_clf.fit(X_train, y_bin)
        self.multi_clf.fit(X_train, y_cat)

        normal_mask = y_bin == 0
        self.anomaly_detector.fit(X_train[normal_mask] if normal_mask.sum() > 20 else X_train)

        metrics = {}
        if test_df is not None and len(test_df) > 0:
            X_test = self._transform_df(test_df, fit=False)
            preds = self.binary_clf.predict(X_test)
            metrics["binary_report"] = classification_report(
                test_df["label"].astype(int).values, preds, output_dict=True, zero_division=0
            )

        joblib.dump(
            {
                "cat_encoder": self.cat_encoder,
                "scaler": self.scaler,
                "binary_clf": self.binary_clf,
                "multi_clf": self.multi_clf,
                "anomaly_detector": self.anomaly_detector,
                "metrics": metrics,
            },
            MODEL_BUNDLE_PATH,
        )
        self.explainer = shap.TreeExplainer(self.binary_clf)
        self.is_loaded = True
        return metrics

    def load(self) -> Dict[str, Any]:
        if not MODEL_BUNDLE_PATH.exists():
            raise FileNotFoundError(
                f"Model not found at {MODEL_BUNDLE_PATH}. Place official UNSW-NB15 CSVs in data/ and run `python train.py`."
            )
        bundle = joblib.load(MODEL_BUNDLE_PATH)
        self.cat_encoder = bundle["cat_encoder"]
        self.scaler = bundle["scaler"]
        self.binary_clf = bundle["binary_clf"]
        self.multi_clf = bundle["multi_clf"]
        self.anomaly_detector = bundle["anomaly_detector"]
        self.explainer = shap.TreeExplainer(self.binary_clf)
        self.is_loaded = True
        return bundle.get("metrics", {})

    def predict_and_explain(
        self, feature_dict: Dict[str, Any], force_category: str = ""
    ) -> Dict[str, Any]:
        if not self.is_loaded:
            self.load()

        X = self._transform_df(pd.DataFrame([feature_dict]), fit=False)
        attack_prob = float(self.binary_clf.predict_proba(X)[0][1])
        multi_probs = self.multi_clf.predict_proba(X)[0]
        predicted_cat = str(self.multi_clf.classes_[int(np.argmax(multi_probs))])

        raw_iso = float(self.anomaly_detector.decision_function(X)[0])
        anomaly_score = float(np.clip(0.5 - raw_iso * 2.5, 0.0, 1.0))

        is_zero_day = False
        if force_category:
            predicted_cat = force_category
            attack_prob = max(attack_prob, 0.92)
        elif attack_prob < 0.45 and anomaly_score >= 0.78:
            predicted_cat = "Zero-Day Anomaly"
            is_zero_day = True
        elif attack_prob >= 0.55 and predicted_cat == "Normal":
            non_normal = [
                (c, p) for c, p in zip(self.multi_clf.classes_, multi_probs) if c != "Normal"
            ]
            if non_normal:
                predicted_cat = max(non_normal, key=lambda x: x[1])[0]

        shap_vals = self.explainer.shap_values(X)
        if isinstance(shap_vals, list):
            contrib = np.asarray(shap_vals[1][0], dtype=float)
        elif np.asarray(shap_vals).ndim == 3:
            contrib = np.asarray(shap_vals[0, :, 1], dtype=float)
        else:
            contrib = np.asarray(shap_vals[0], dtype=float)

        order = np.argsort(np.abs(contrib))[::-1][:6]
        top_features: List[Dict[str, Any]] = []
        for idx in order:
            fname = FEATURE_COLS[idx]
            impact = round(float(contrib[idx]), 4)
            top_features.append({
                "feature": fname,
                "value": str(feature_dict.get(fname, 0)),
                "impact": impact,
                "direction": "Increases Threat Risk" if impact > 0 else "Reduces Threat Risk",
            })

        return {
            "attack_probability": round(attack_prob, 4),
            "predicted_category": predicted_cat,
            "anomaly_score": round(anomaly_score, 4),
            "is_zero_day": is_zero_day,
            "shap_top_features": top_features,
        }

