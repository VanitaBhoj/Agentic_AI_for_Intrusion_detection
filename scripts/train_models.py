"""Train RF, XGBoost, and Isolation Forest on the reduced CICIDS2017 file."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.cicids import LABEL_BY_NUM, MULTICLASS_CSV, label_from_num  # noqa: E402
from src.config import MODELS_DIR, PROJECT_ROOT  # noqa: E402
from src.features import FEATURES  # noqa: E402
from src.preprocess import coerce_numeric_features  # noqa: E402

REPORTS_DIR = PROJECT_ROOT / "reports"


def load_cicids() -> pd.DataFrame | None:
    if not MULTICLASS_CSV.exists():
        return None
    print(f"Loading {MULTICLASS_CSV}")
    df = pd.read_csv(MULTICLASS_CSV)
    df.columns = [c.strip() for c in df.columns]
    rename = {
        "Fwd Packet Length Max": "fwd_packet_length_max",
        "Fwd Packet Length Mean": "fwd_packet_length_mean",
        "Fwd Packet Length Std": "fwd_packet_length_std",
        "Bwd Packet Length Std": "bwd_packet_length_std",
    }
    df = df.rename(columns=rename)
    df["label"] = df["label_num"].map(label_from_num)
    df = coerce_numeric_features(df)
    return df


def subsample(df: pd.DataFrame, max_per_class: int = 25000) -> pd.DataFrame:
    parts = []
    for _, group in df.groupby("label"):
        n = min(len(group), max_per_class)
        parts.append(group.sample(n, random_state=42))
    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=42)


def binary_metrics(y_true, y_pred, name: str) -> dict:
    report = classification_report(y_true, y_pred, digits=4)
    print(f"\n{name}\n{report}")
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
    return {
        "name": name,
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": fpr,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "report": report,
    }


def main():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    df = load_cicids()
    source = "CICIDS2017-reduced-multiclass"
    if df is None:
        raise SystemExit(f"Dataset not found: {MULTICLASS_CSV}")

    sampled = subsample(df)
    print("Sample class counts:\n", sampled["label"].value_counts())

    X = sampled[FEATURES]
    y_text = sampled["label"].astype(str)
    y_bin = (y_text != "BENIGN").astype(int)

    encoder = LabelEncoder()
    y_multi = encoder.fit_transform(y_text)

    X_train, X_test, yb_train, yb_test, ym_train, ym_test = train_test_split(
        X, y_bin, y_multi, test_size=0.25, random_state=42, stratify=y_bin
    )

    rf_bin = RandomForestClassifier(
        n_estimators=120, random_state=42, n_jobs=-1, class_weight="balanced"
    )
    rf_bin.fit(X_train, yb_train)
    rf_metrics = binary_metrics(yb_test, rf_bin.predict(X_test), "RandomForest binary")

    xgb_bin = XGBClassifier(
        n_estimators=160,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        n_jobs=-1,
        tree_method="hist",
        eval_metric="logloss",
        random_state=42,
    )
    xgb_bin.fit(X_train, yb_train)
    xgb_metrics = binary_metrics(yb_test, xgb_bin.predict(X_test), "XGBoost binary")

    best_bin = xgb_bin if xgb_metrics["f1"] >= rf_metrics["f1"] else rf_bin
    best_bin_name = "xgboost" if best_bin is xgb_bin else "random_forest"

    rf_multi = RandomForestClassifier(
        n_estimators=120, random_state=42, n_jobs=-1, class_weight="balanced"
    )
    rf_multi.fit(X_train, ym_train)
    print("\nRandomForest multiclass")
    print(
        classification_report(
            ym_test,
            rf_multi.predict(X_test),
            labels=list(range(len(encoder.classes_))),
            target_names=encoder.classes_,
            digits=4,
            zero_division=0,
        )
    )

    xgb_multi = XGBClassifier(
        n_estimators=160,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        n_jobs=-1,
        tree_method="hist",
        eval_metric="mlogloss",
        random_state=42,
    )
    xgb_multi.fit(X_train, ym_train)
    xgb_multi_f1 = f1_score(ym_test, xgb_multi.predict(X_test), average="macro")
    rf_multi_f1 = f1_score(ym_test, rf_multi.predict(X_test), average="macro")
    best_multi = xgb_multi if xgb_multi_f1 >= rf_multi_f1 else rf_multi
    best_multi_name = "xgboost" if best_multi is xgb_multi else "random_forest"
    print(f"Multiclass macro F1 RF={rf_multi_f1:.4f} XGB={xgb_multi_f1:.4f}")

    iso = IsolationForest(n_estimators=120, contamination=0.12, random_state=42, n_jobs=-1)
    benign_train = X_train[yb_train == 0]
    iso.fit(benign_train if len(benign_train) else X_train)

    joblib.dump(rf_bin, MODELS_DIR / "rf_binary.joblib")
    joblib.dump(xgb_bin, MODELS_DIR / "xgb_binary.joblib")
    joblib.dump(best_bin, MODELS_DIR / "binary_best.joblib")
    joblib.dump(rf_multi, MODELS_DIR / "rf_multiclass.joblib")
    joblib.dump(xgb_multi, MODELS_DIR / "xgb_multiclass.joblib")
    joblib.dump(best_multi, MODELS_DIR / "multiclass_best.joblib")
    joblib.dump(encoder, MODELS_DIR / "label_encoder.joblib")
    joblib.dump(FEATURES, MODELS_DIR / "feature_names.joblib")
    joblib.dump(iso, MODELS_DIR / "isolation_forest.joblib")

    metrics = {
        "source": source,
        "rows_used": int(len(sampled)),
        "features": FEATURES,
        "label_map": LABEL_BY_NUM,
        "binary_best": best_bin_name,
        "multiclass_best": best_multi_name,
        "random_forest_binary": rf_metrics,
        "xgboost_binary": xgb_metrics,
        "multiclass_macro_f1": {"random_forest": rf_multi_f1, "xgboost": xgb_multi_f1},
        "classes": list(encoder.classes_),
    }
    (REPORTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (REPORTS_DIR / "binary_rf.txt").write_text(rf_metrics["report"], encoding="utf-8")
    (REPORTS_DIR / "binary_xgb.txt").write_text(xgb_metrics["report"], encoding="utf-8")
    print(f"Saved models to {MODELS_DIR} and metrics to {REPORTS_DIR}")


if __name__ == "__main__":
    main()
