import os
import zipfile
import numpy as np
import pandas as pd
from config import Config

# Locked 25 live-compatible CNS2022 CICIDS2017 features
# (all 26 prior live features minus ephemeral src_port; protocol retained per Track 1A audit)
FEATURE_COLUMNS = [
    "flow_duration",
    "dst_port",
    "protocol",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "tot_fwd_bytes",
    "tot_bwd_bytes",
    "pkt_len_min",
    "pkt_len_max",
    "pkt_len_mean",
    "pkt_len_std",
    "flow_bytes_per_sec",
    "flow_pkts_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "syn_flag_cnt",
    "fin_flag_cnt",
    "rst_flag_cnt",
    "psh_flag_cnt",
    "ack_flag_cnt",
    "urg_flag_cnt",
    "header_len_fwd",
    "header_len_bwd",
    "fwd_pkt_mean",
    "bwd_pkt_mean",
]

# Exact column mapping from CNS2022 Improved CICIDS2017 (GintsEngelen/CICFlowMeter) -> FEATURE_COLUMNS
CNS2022_COLUMN_MAP = {
    "Flow Duration": "flow_duration",
    "Dst Port": "dst_port",
    "Protocol": "protocol",
    "Total Fwd Packet": "tot_fwd_pkts",
    "Total Bwd packets": "tot_bwd_pkts",
    "Total Length of Fwd Packet": "tot_fwd_bytes",
    "Total Length of Bwd Packet": "tot_bwd_bytes",
    "Packet Length Min": "pkt_len_min",
    "Packet Length Max": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_pkts_per_sec",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "SYN Flag Count": "syn_flag_cnt",
    "FIN Flag Count": "fin_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "Fwd Header Length": "header_len_fwd",
    "Bwd Header Length": "header_len_bwd",
    "Fwd Packet Length Mean": "fwd_pkt_mean",
    "Bwd Packet Length Mean": "bwd_pkt_mean",
}

ATTACK_CATEGORIES = [
    "Normal",
    "DoS / DDoS",
    "PortScan",
    "Brute Force",
    "Web Attack",
    "Botnet",
]

# Rare attack labels retained as Binary Malicious (1), excluded from 6-class Multiclass training
BINARY_ONLY_RARE_LABELS = {"Heartbleed", "Infiltration"}

# Explicit CNS2022 non-Attempted label mapping (documented in Track 1A audit)
# Note: 'Infiltration - Portscan' (71,767 Thursday Nmap port-scan flows across 11 targets)
# is grouped under 'PortScan' alongside Friday 'Portscan' (159,066 flows).
CNS2022_LABEL_MAP = {
    "BENIGN": "Normal",
    "DoS Hulk": "DoS / DDoS",
    "DDoS": "DoS / DDoS",
    "DoS GoldenEye": "DoS / DDoS",
    "DoS Slowloris": "DoS / DDoS",
    "DoS Slowhttptest": "DoS / DDoS",
    "Portscan": "PortScan",
    "Infiltration - Portscan": "PortScan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack - SQL Injection": "Web Attack",
    "Botnet": "Botnet",
    "Heartbleed": "Heartbleed",
    "Infiltration": "Infiltration",
}

UNSW_CATEGORICAL_COLUMNS = ["proto", "service", "state"]
UNSW_EXCLUDED_COLUMNS = ["id", "attack_cat", "label"]


def load_cns2022_dataset(zip_path=None):
    """
    Loads and cleans the authentic CNS2022 Improved CICIDS2017 dataset directly from
    CICIDS2017_improved.zip without substituting synthetic data.

    Cleaning & Policy 1 rules (established in Track 1A audit):
    1. Retain only TCP (6), UDP (17), and ICMP (1) flows (exclude Protocol == 0).
    2. Exclude negative header-length 16-bit overflow artifacts and negative durations.
    3. Map zero-duration +/-inf or NaN rate values to 0.0 (consistent with live FlowExtractor).
    4. Policy 1 for Attempted records (Attempted Category != -1): exclude from training/primary
       test splits and return separately as `attempted_df` for diagnostic evaluation.
    5. Deduplicate exact (25 features + mapped label) rows and exclude conflicting-label exact
       25-feature hashes prior to splitting to eliminate train/test duplicate leakage.

    Returns:
        (clean_df, attempted_df, cleaning_audit)
    """
    archive_path = zip_path or Config.CICIDS2017_IMPROVED_ZIP
    if not os.path.exists(archive_path):
        raise FileNotFoundError(
            f"Authentic CNS2022 CICIDS2017 archive not found at {archive_path}. "
            "Place CICIDS2017_improved.zip in data/raw/cicids2017/ before training."
        )

    usecols = list(CNS2022_COLUMN_MAP.keys()) + ["Timestamp", "Label", "Attempted Category"]
    frames = []
    raw_total_rows = 0

    with zipfile.ZipFile(archive_path, "r") as zf:
        csv_files = sorted(n for n in zf.namelist() if n.lower().endswith(".csv"))
        if not csv_files:
            raise ValueError(f"No CSV files found inside {archive_path}")
        for fname in csv_files:
            with zf.open(fname) as f:
                part = pd.read_csv(f, usecols=usecols, low_memory=False)
            part["source_day"] = os.path.splitext(os.path.basename(fname))[0]
            raw_total_rows += len(part)
            frames.append(part)

    df = pd.concat(frames, ignore_index=True)
    df.rename(columns=CNS2022_COLUMN_MAP, inplace=True)
    df.rename(
        columns={
            "Timestamp": "timestamp",
            "Label": "raw_label",
            "Attempted Category": "attempted_category",
        },
        inplace=True,
    )

    # Convert all 25 features to numeric float64 cleanly
    for col in FEATURE_COLUMNS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # 1. Exclude Protocol == 0 (unsupported by TCP/UDP/ICMP extractor)
    mask_supported_proto = df["protocol"].isin([1, 6, 17])
    dropped_proto_0 = int((~mask_supported_proto).sum())
    df = df.loc[mask_supported_proto].copy()

    # 2. Exclude negative duration or negative header-length overflow rows
    mask_non_neg = (
        (df["flow_duration"] >= 0)
        & (df["header_len_fwd"] >= 0)
        & (df["header_len_bwd"] >= 0)
    )
    dropped_neg_artifacts = int((~mask_non_neg).sum())
    df = df.loc[mask_non_neg].copy()

    # 3. Unified zero-duration / infinite rate handling (map non-finite rate values to 0.0)
    rate_cols = ["flow_bytes_per_sec", "flow_pkts_per_sec"]
    zero_dur_rows = int((df["flow_duration"] == 0).sum())
    inf_rate_fixes = 0
    for rcol in rate_cols:
        bad_mask = (~np.isfinite(df[rcol].to_numpy(dtype=np.float64))) | (df["flow_duration"] == 0)
        inf_rate_fixes += int(bad_mask.sum())
        df.loc[bad_mask, rcol] = 0.0

    # Verify zero remaining NaN / Inf across all 25 features
    feat_matrix = df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    finite_mask = np.isfinite(feat_matrix).all(axis=1)
    dropped_non_finite = int((~finite_mask).sum())
    if dropped_non_finite > 0:
        df = df.loc[finite_mask].copy()

    # Parse timestamps for chronological leakage audit
    df["timestamp_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")

    # 4. Separate Policy 1 Attempted diagnostic holdout (Attempted Category != -1)
    df["raw_label"] = df["raw_label"].astype(str).str.strip()
    mask_attempted = df["attempted_category"] != -1
    attempted_df = df.loc[mask_attempted].copy().reset_index(drop=True)
    main_df = df.loc[~mask_attempted].copy().reset_index(drop=True)

    # Map confirmed/benign labels
    unmapped = set(main_df["raw_label"].unique()) - set(CNS2022_LABEL_MAP.keys())
    if unmapped:
        raise ValueError(f"Unexpected unmapped non-Attempted CNS2022 labels: {sorted(unmapped)}")

    main_df["attack_category"] = main_df["raw_label"].map(CNS2022_LABEL_MAP)
    main_df["label"] = (main_df["attack_category"] != "Normal").astype(np.int8)

    # 5. Deduplicate exact (25 features + attack_category) rows and remove conflicting-label feature hashes
    rows_before_dedup = int(len(main_df))
    # Sort by timestamp first so deduplication preserves earliest chronological observation
    main_df.sort_values("timestamp_dt", kind="mergesort", inplace=True)
    main_df.reset_index(drop=True, inplace=True)

    feat_hash = pd.util.hash_pandas_object(main_df[FEATURE_COLUMNS], index=False)
    main_df["_feat_hash"] = feat_hash

    # Identify feature hashes mapped to more than one distinct attack_category
    hash_label_nunique = main_df.groupby("_feat_hash")["attack_category"].nunique()
    conflicting_hashes = set(hash_label_nunique[hash_label_nunique > 1].index)
    mask_conflict = main_df["_feat_hash"].isin(conflicting_hashes)
    dropped_conflicting_rows = int(mask_conflict.sum())
    if dropped_conflicting_rows > 0:
        main_df = main_df.loc[~mask_conflict].copy()

    # Drop exact duplicates on (25 features + attack_category)
    before_exact_dedup = int(len(main_df))
    main_df.drop_duplicates(subset=FEATURE_COLUMNS + ["attack_category"], keep="first", inplace=True)
    dropped_exact_duplicates = before_exact_dedup - int(len(main_df))
    main_df.drop(columns=["_feat_hash"], inplace=True)
    main_df.reset_index(drop=True, inplace=True)

    # Downcast features to float32 for low memory footprint
    for col in FEATURE_COLUMNS:
        main_df[col] = main_df[col].astype(np.float32)
        attempted_df[col] = attempted_df[col].astype(np.float32)

    cleaning_audit = {
        "source_archive": os.path.basename(archive_path),
        "raw_total_rows": raw_total_rows,
        "dropped_unsupported_protocol_0": dropped_proto_0,
        "dropped_negative_header_or_duration": dropped_neg_artifacts,
        "zero_duration_rows_sanitized": zero_dur_rows,
        "non_finite_rate_cells_zeroed": inf_rate_fixes,
        "dropped_other_non_finite_rows": dropped_non_finite,
        "attempted_holdout_rows": int(len(attempted_df)),
        "attempted_policy": "Policy 1: Excluded from training/primary test; evaluated separately as diagnostic holdout",
        "rows_before_dedup": rows_before_dedup,
        "dropped_conflicting_label_rows": dropped_conflicting_rows,
        "dropped_exact_duplicate_rows": dropped_exact_duplicates,
        "final_clean_rows": int(len(main_df)),
        "feature_count": len(FEATURE_COLUMNS),
        "feature_columns": list(FEATURE_COLUMNS),
        "class_distribution_after_cleaning": {
            str(k): int(v) for k, v in main_df["attack_category"].value_counts().items()
        },
    }

    return main_df, attempted_df, cleaning_audit


def load_unsw_nb15_dataset(train_path=None, test_path=None):
    """
    Loads the official UNSW-NB15 training (175,341) and testing (82,332) partitions
    for strictly independent evaluation (no cross-dataset feature merging or label relabeling).

    Enforces all 6 input verification assertions:
    1. Official train/test partitions preserved.
    2. `id` excluded from X.
    3. `attack_cat` used only as multiclass target y_multi (never in X).
    4. `label` used only as binary target y_bin (never in X).
    5. Categorical columns (`proto`, `service`, `state`) identified for train-only encoding.
    6. Exact label consistency (`label == 0` iff `attack_cat == 'Normal'`) verified.
    """
    tr_path = train_path or Config.UNSW_NB15_TRAIN_CSV
    te_path = test_path or Config.UNSW_NB15_TEST_CSV
    if not os.path.exists(tr_path) or not os.path.exists(te_path):
        raise FileNotFoundError(
            f"Official UNSW-NB15 CSV files not found at {tr_path} and {te_path}."
        )

    train_df = pd.read_csv(tr_path, low_memory=False)
    test_df = pd.read_csv(te_path, low_memory=False)

    assert len(train_df) == 175341, f"Expected 175,341 UNSW-NB15 train rows, got {len(train_df)}"
    assert len(test_df) == 82332, f"Expected 82,332 UNSW-NB15 test rows, got {len(test_df)}"
    assert list(train_df.columns) == list(test_df.columns), "UNSW-NB15 train/test columns differ"

    for col in UNSW_EXCLUDED_COLUMNS:
        assert col in train_df.columns and col in test_df.columns, f"Missing expected UNSW-NB15 column: {col}"

    y_bin_train = train_df["label"].astype(int).to_numpy()
    y_bin_test = test_df["label"].astype(int).to_numpy()
    y_multi_train = train_df["attack_cat"].astype(str).str.strip().to_numpy()
    y_multi_test = test_df["attack_cat"].astype(str).str.strip().to_numpy()

    assert bool(((y_multi_train == "Normal") == (y_bin_train == 0)).all()), "Train label/attack_cat mismatch"
    assert bool(((y_multi_test == "Normal") == (y_bin_test == 0)).all()), "Test label/attack_cat mismatch"

    feature_cols = [c for c in train_df.columns if c not in UNSW_EXCLUDED_COLUMNS]
    X_train = train_df[feature_cols].copy()
    X_test = test_df[feature_cols].copy()

    # Explicit leakage assertions
    for forbidden in UNSW_EXCLUDED_COLUMNS:
        assert forbidden not in X_train.columns, f"Forbidden column '{forbidden}' found in X_train"
        assert forbidden not in X_test.columns, f"Forbidden column '{forbidden}' found in X_test"

    numeric_cols = [c for c in feature_cols if c not in UNSW_CATEGORICAL_COLUMNS]
    for c in UNSW_CATEGORICAL_COLUMNS:
        X_train[c] = X_train[c].astype(str).str.strip()
        X_test[c] = X_test[c].astype(str).str.strip()

    unseen_categories = {}
    for c in UNSW_CATEGORICAL_COLUMNS:
        unseen = sorted(set(X_test[c].unique()) - set(X_train[c].unique()))
        unseen_categories[c] = unseen

    meta = {
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "feature_count": len(feature_cols),
        "numeric_columns": numeric_cols,
        "categorical_columns": list(UNSW_CATEGORICAL_COLUMNS),
        "unseen_test_categories": unseen_categories,
        "native_classes": sorted(set(y_multi_train.tolist()) | set(y_multi_test.tolist())),
    }
    return X_train, X_test, y_bin_train, y_bin_test, y_multi_train, y_multi_test, meta


def ensure_datasets_exist(force_regenerate=False):
    """
    Verifies authentic public dataset presence without generating synthetic replacements.
    Maintains backward compatibility with app.py startup initialization.
    """
    os.makedirs(Config.DATA_DIR, exist_ok=True)
    cic_ok = os.path.exists(Config.CICIDS2017_IMPROVED_ZIP)
    unsw_ok = os.path.exists(Config.UNSW_NB15_TRAIN_CSV) and os.path.exists(Config.UNSW_NB15_TEST_CSV)
    return (
        Config.UNSW_NB15_TRAIN_CSV if unsw_ok else None,
        Config.CICIDS2017_IMPROVED_ZIP if cic_ok else None,
    )
