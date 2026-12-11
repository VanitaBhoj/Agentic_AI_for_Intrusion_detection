from __future__ import annotations

import numpy as np
import pandas as pd

from src.features import FEATURES, normalize_feature_name


def clean_column_names(df: pd.DataFrame) -> pd.DataFrame:
    renamed = {col: normalize_feature_name(col) for col in df.columns}
    out = df.rename(columns=renamed)
    if "label" in out.columns:
        out["label"] = out["label"].astype(str).str.strip()
    return out


def coerce_numeric_features(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for column in FEATURES:
        if column not in out.columns:
            out[column] = 0.0
        out[column] = pd.to_numeric(out[column], errors="coerce")
    out[FEATURES] = out[FEATURES].replace([np.inf, -np.inf], np.nan)
    out[FEATURES] = out[FEATURES].fillna(0.0)
    return out


def drop_leakage_fields(df: pd.DataFrame) -> pd.DataFrame:
    leakage = {
        "flow_id",
        "source_ip",
        "destination_ip",
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
    }
    keep = [c for c in df.columns if c not in leakage]
    return df[keep]


def binary_label_from_text(label: str) -> int:
    return 0 if str(label).strip().upper() in {"BENIGN", "NORMAL", "0"} else 1
