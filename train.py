import sys
import numpy as np
import pandas as pd

from src.config import CATEGORICAL_COLS, NUMERIC_COLS, TEST_CSV, TRAIN_CSV
from src.ml_engine import CyberShieldML


def load_real_unsw(csv_path) -> pd.DataFrame:
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = [c.strip().lower() for c in df.columns]
    for col in CATEGORICAL_COLS:
        df[col] = df[col].fillna("unknown").astype(str).str.strip().replace("-", "none")
    for col in NUMERIC_COLS:
        df[col] = (
            pd.to_numeric(df[col], errors="coerce")
            .replace([np.inf, -np.inf], np.nan)
            .fillna(0.0)
        )
    df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    return df


def main():
    if not TRAIN_CSV.exists() or not TEST_CSV.exists():
        print(
            "[ERROR] Official UNSW-NB15 CSV files are missing.\n"
            "Download UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv from Kaggle or UNSW Canberra\n"
            f"and place them at:\n  - {TRAIN_CSV}\n  - {TEST_CSV}"
        )
        sys.exit(1)

    train_df = load_real_unsw(TRAIN_CSV)
    test_df = load_real_unsw(TEST_CSV)
    print(f"[INFO] Training on {len(train_df):,} real UNSW-NB15 flows | Evaluating on {len(test_df):,} real flows...")

    engine = CyberShieldML()
    metrics = engine.train(train_df, test_df)
    rep = metrics.get("binary_report", {})
    print(
        f"[SUCCESS] Model saved! "
        f"Accuracy: {rep.get('accuracy', 0)*100:.2f}% | "
        f"Precision: {rep.get('1', {}).get('precision', 0)*100:.2f}% | "
        f"Recall: {rep.get('1', {}).get('recall', 0)*100:.2f}% | "
        f"F1: {rep.get('1', {}).get('f1-score', 0)*100:.2f}%"
    )


if __name__ == "__main__":
    main()