"""
Exports a compact, reproducible set of genuine held-out CNS2022 Improved CICIDS2017
test-split flows (strictly from the 20% test partition with random_state=42 — ZERO
training rows) for authentic replay in the NIDS Traffic Monitor demo controls.
"""
import json
import os
import sys
import zipfile
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from config import Config
from core.dataset_loader import (
    ATTACK_CATEGORIES,
    CNS2022_COLUMN_MAP,
    CNS2022_LABEL_MAP,
    FEATURE_COLUMNS,
)


def export_heldout_test_samples(samples_per_class=20, out_path=None):
    archive_path = Config.CICIDS2017_IMPROVED_ZIP
    if not os.path.exists(archive_path):
        raise FileNotFoundError(f"CNS2022 archive not found: {archive_path}")

    usecols = list(CNS2022_COLUMN_MAP.keys()) + [
        "Src IP",
        "Src Port",
        "Dst IP",
        "Timestamp",
        "Label",
        "Attempted Category",
    ]
    frames = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        for fname in sorted(n for n in zf.namelist() if n.lower().endswith(".csv")):
            with zf.open(fname) as f:
                part = pd.read_csv(f, usecols=usecols, low_memory=False)
            part["source_day"] = os.path.splitext(os.path.basename(fname))[0]
            frames.append(part)

    df = pd.concat(frames, ignore_index=True)
    df.rename(columns=CNS2022_COLUMN_MAP, inplace=True)
    df.rename(
        columns={
            "Src IP": "src_ip",
            "Src Port": "src_port",
            "Dst IP": "dst_ip",
            "Timestamp": "timestamp",
            "Label": "raw_label",
            "Attempted Category": "attempted_category",
        },
        inplace=True,
    )

    for col in FEATURE_COLUMNS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # Apply exact identical cleaning & ordering as load_cns2022_dataset()
    df = df.loc[df["protocol"].isin([1, 6, 17])].copy()
    df = df.loc[
        (df["flow_duration"] >= 0)
        & (df["header_len_fwd"] >= 0)
        & (df["header_len_bwd"] >= 0)
    ].copy()
    for rcol in ["flow_bytes_per_sec", "flow_pkts_per_sec"]:
        bad = (~np.isfinite(df[rcol].to_numpy(dtype=np.float64))) | (df["flow_duration"] == 0)
        df.loc[bad, rcol] = 0.0
    df = df.loc[np.isfinite(df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)).all(axis=1)].copy()
    df["timestamp_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["raw_label"] = df["raw_label"].astype(str).str.strip()

    # Policy 1: exclude Attempted rows
    df = df.loc[df["attempted_category"] == -1].copy().reset_index(drop=True)
    df["attack_category"] = df["raw_label"].map(CNS2022_LABEL_MAP)

    # Identical chronological sort + exact deduplication + conflict removal
    df.sort_values("timestamp_dt", kind="mergesort", inplace=True)
    df.reset_index(drop=True, inplace=True)
    df["_feat_hash"] = pd.util.hash_pandas_object(df[FEATURE_COLUMNS], index=False)
    hash_nunique = df.groupby("_feat_hash")["attack_category"].nunique()
    conflicting = set(hash_nunique[hash_nunique > 1].index)
    if conflicting:
        df = df.loc[~df["_feat_hash"].isin(conflicting)].copy()
    df.drop_duplicates(subset=FEATURE_COLUMNS + ["attack_category"], keep="first", inplace=True)
    df.drop(columns=["_feat_hash"], inplace=True)
    df.reset_index(drop=True, inplace=True)

    # Exact identical 80/20 stratified split (random_state=42) -> sample ONLY from idx_test!
    idx_all = np.arange(len(df))
    _, idx_test = train_test_split(
        idx_all, test_size=0.20, random_state=42, stratify=df["attack_category"].to_numpy()
    )
    test_df = df.iloc[idx_test].reset_index(drop=True)

    rng = np.random.RandomState(42)
    samples = {}
    for cat in ATTACK_CATEGORIES:
        sub = test_df.loc[test_df["attack_category"] == cat]
        n_pick = min(samples_per_class, len(sub))
        chosen_idx = rng.choice(len(sub), size=n_pick, replace=False)
        chosen = sub.iloc[chosen_idx]
        cat_records = []
        for _, row in chosen.iterrows():
            proto = int(row["protocol"])
            rec = {
                "src_ip": str(row["src_ip"]),
                "dst_ip": str(row["dst_ip"]),
                "src_port": int(row["src_port"]) if pd.notna(row["src_port"]) else 0,
                "protocol_name": "TCP" if proto == 6 else ("UDP" if proto == 17 else "ICMP"),
                "ground_truth_category": cat,
                "ground_truth_raw_label": str(row["raw_label"]),
                "source_day": str(row["source_day"]),
                "source_timestamp": str(row["timestamp"]),
            }
            for col in FEATURE_COLUMNS:
                val = float(row[col])
                rec[col] = int(val) if col in (
                    "dst_port", "protocol", "tot_fwd_pkts", "tot_bwd_pkts",
                    "tot_fwd_bytes", "tot_bwd_bytes", "syn_flag_cnt", "fin_flag_cnt",
                    "rst_flag_cnt", "psh_flag_cnt", "ack_flag_cnt", "urg_flag_cnt",
                    "header_len_fwd", "header_len_bwd"
                ) else round(val, 6)
            cat_records.append(rec)
        samples[cat] = cat_records

    payload = {
        "metadata": {
            "source": "CNS2022 Improved CICIDS2017 (20% held-out stratified test split, random_state=42)",
            "training_rows_included": 0,
            "feature_count": len(FEATURE_COLUMNS),
            "samples_per_category": {k: len(v) for k, v in samples.items()},
        },
        "samples": samples,
    }

    dest = out_path or os.path.join(Config.DATA_DIR, "demo_test_samples.json")
    with open(dest, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[+] Exported held-out CNS2022 test replay samples to {dest}")
    print("    Counts:", payload["metadata"]["samples_per_category"])
    return dest


if __name__ == "__main__":
    export_heldout_test_samples()
