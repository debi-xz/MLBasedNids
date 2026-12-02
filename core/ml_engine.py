import json
import os
import time
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from config import Config
from core.dataset_loader import (
    ATTACK_CATEGORIES,
    BINARY_ONLY_RARE_LABELS,
    FEATURE_COLUMNS,
    load_cns2022_dataset,
)
from core.feature_transformer import FeatureTransformer


def _measure_single_flow_latency_ms(model, X_sample, n_runs=100):
    """Measures genuine single-flow (batch_size=1) predict_proba latency in ms."""
    prev_jobs = getattr(model, "n_jobs", None)
    if prev_jobs is not None:
        model.n_jobs = 1
    try:
        n = min(n_runs, len(X_sample))
        # Warm-up
        for i in range(min(5, n)):
            model.predict_proba(X_sample[i : i + 1])
        lats = []
        for i in range(n):
            t0 = time.perf_counter()
            model.predict_proba(X_sample[i : i + 1])
            lats.append((time.perf_counter() - t0) * 1000.0)
        return {
            "mean_ms": round(float(np.mean(lats)), 3),
            "p95_ms": round(float(np.percentile(lats, 95)), 3),
            "runs": int(n),
        }
    finally:
        if prev_jobs is not None:
            model.n_jobs = prev_jobs


def _evaluate_binary_model(model, X_test, y_test, train_time_sec, name):
    """Evaluates binary classifier with genuine measured batch & single-flow latency."""
    t0 = time.perf_counter()
    probs = model.predict_proba(X_test)[:, 1]
    batch_ms_per_flow = ((time.perf_counter() - t0) / max(1, len(X_test))) * 1000.0
    preds = (probs >= Config.DETECTION_THRESHOLD).astype(np.int8)

    single_lat = _measure_single_flow_latency_ms(model, X_test, n_runs=100)
    return {
        "model_name": name,
        "accuracy": round(float(accuracy_score(y_test, preds)), 6),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 6),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 6),
        "confusion_matrix": confusion_matrix(y_test, preds, labels=[0, 1]).tolist(),
        "training_time_seconds": round(float(train_time_sec), 3),
        "batch_latency_ms_per_flow": round(float(batch_ms_per_flow), 5),
        "single_flow_latency_ms": single_lat,
    }


def _evaluate_multiclass_model(model, X_test, y_test, labels):
    """Evaluates multiclass classifier with per-class precision/recall/F1/support."""
    t0 = time.perf_counter()
    probs = model.predict_proba(X_test)
    batch_ms_per_flow = ((time.perf_counter() - t0) / max(1, len(X_test))) * 1000.0
    best_idx = np.argmax(probs, axis=1)
    preds = model.classes_[best_idx]

    report_dict = classification_report(
        y_test, preds, labels=labels, output_dict=True, zero_division=0
    )
    per_class = {
        lbl: {
            "precision": round(float(report_dict[lbl]["precision"]), 6),
            "recall": round(float(report_dict[lbl]["recall"]), 6),
            "f1_score": round(float(report_dict[lbl]["f1-score"]), 6),
            "support": int(report_dict[lbl]["support"]),
        }
        for lbl in labels
    }
    return {
        "accuracy": round(float(accuracy_score(y_test, preds)), 6),
        "f1_macro": round(float(f1_score(y_test, preds, average="macro", zero_division=0)), 6),
        "f1_weighted": round(float(f1_score(y_test, preds, average="weighted", zero_division=0)), 6),
        "categories": list(labels),
        "per_class": per_class,
        "confusion_matrix": confusion_matrix(y_test, preds, labels=labels).tolist(),
        "batch_latency_ms_per_flow": round(float(batch_ms_per_flow), 5),
    }


class MLEngine:
    # High-confidence binary threshold for retaining uncategorized/rare attacks (e.g. Heartbleed/Infiltration)
    UNCATEGORIZED_BINARY_THRESHOLD = 0.75
    MULTICLASS_CONFIDENCE_THRESHOLD = 0.55

    def __init__(self, model_name="random_forest"):
        self.model_name = model_name
        self.model_path = os.path.join(Config.MODEL_DIR, f"{model_name}_nids.joblib")
        self.multiclass_model_path = os.path.join(Config.MODEL_DIR, f"{model_name}_multi_nids.joblib")
        self.binary_model = None
        self.multiclass_model = None
        self.transformer = FeatureTransformer()
        self.load_models()

    def load_models(self):
        """Loads pre-trained binary and multiclass models if compatible with the 25-feature schema."""
        expected_features = len(FEATURE_COLUMNS)

        if os.path.exists(self.model_path):
            try:
                loaded = joblib.load(self.model_path)
                n_in = getattr(loaded, "n_features_in_", None)
                if n_in is not None and n_in != expected_features:
                    print(
                        f"[!] Warning: Binary model expects {n_in} features, "
                        f"current schema has {expected_features}. Retraining required."
                    )
                    self.binary_model = None
                else:
                    if hasattr(loaded, "n_jobs"):
                        loaded.n_jobs = 1
                    self.binary_model = loaded
            except Exception as e:
                print(f"[!] Warning: Could not load binary model: {e}")
                self.binary_model = None

        if os.path.exists(self.multiclass_model_path):
            try:
                loaded = joblib.load(self.multiclass_model_path)
                n_in = getattr(loaded, "n_features_in_", None)
                if n_in is not None and n_in != expected_features:
                    print(
                        f"[!] Warning: Multiclass model expects {n_in} features, "
                        f"current schema has {expected_features}. Retraining required."
                    )
                    self.multiclass_model = None
                else:
                    if hasattr(loaded, "n_jobs"):
                        loaded.n_jobs = 1
                    self.multiclass_model = loaded
            except Exception as e:
                print(f"[!] Warning: Could not load multiclass model: {e}")
                self.multiclass_model = None

    def _run_chronological_leakage_audit(self, df):
        """
        Secondary leakage diagnostic: within each attack_category, sorts chronologically
        by timestamp_dt and assigns the earliest 80% to train and latest 20% to test.
        Fits a completely independent StandardScaler on chronological train only.
        """
        train_indices = []
        test_indices = []
        for cat, grp in df.groupby("attack_category", sort=False):
            ordered = grp.sort_values("timestamp_dt", kind="mergesort").index.to_numpy()
            if len(ordered) < 2:
                train_indices.append(ordered)
                continue
            split_idx = max(1, int(len(ordered) * 0.80))
            if split_idx >= len(ordered):
                split_idx = len(ordered) - 1
            train_indices.append(ordered[:split_idx])
            test_indices.append(ordered[split_idx:])

        tr_idx = np.concatenate(train_indices)
        te_idx = np.concatenate(test_indices)

        X_tr_raw = df.loc[tr_idx, FEATURE_COLUMNS].to_numpy(dtype=np.float32)
        X_te_raw = df.loc[te_idx, FEATURE_COLUMNS].to_numpy(dtype=np.float32)
        yb_tr = df.loc[tr_idx, "label"].to_numpy(dtype=np.int8)
        yb_te = df.loc[te_idx, "label"].to_numpy(dtype=np.int8)
        ym_tr = df.loc[tr_idx, "attack_category"].to_numpy()
        ym_te = df.loc[te_idx, "attack_category"].to_numpy()

        chrono_scaler = StandardScaler()
        X_tr = chrono_scaler.fit_transform(X_tr_raw).astype(np.float32)
        X_te = chrono_scaler.transform(X_te_raw).astype(np.float32)

        t0 = time.perf_counter()
        bin_rf = RandomForestClassifier(
            n_estimators=60,
            max_depth=18,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        bin_rf.fit(X_tr, yb_tr)
        bin_time = time.perf_counter() - t0
        bin_metrics = _evaluate_binary_model(bin_rf, X_te, yb_te, bin_time, "Random Forest (Chronological 80/20)")

        # 6-class multiclass (excluding rare Heartbleed / Infiltration)
        m_tr = np.isin(ym_tr, ATTACK_CATEGORIES)
        m_te = np.isin(ym_te, ATTACK_CATEGORIES)
        multi_rf = RandomForestClassifier(
            n_estimators=60,
            max_depth=18,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        multi_rf.fit(X_tr[m_tr], ym_tr[m_tr])
        multi_metrics = _evaluate_multiclass_model(multi_rf, X_te[m_te], ym_te[m_te], ATTACK_CATEGORIES)

        return {
            "split_method": "Per-class timestamp-ordered chronological 80/20 holdout",
            "train_samples": int(len(tr_idx)),
            "test_samples": int(len(te_idx)),
            "binary": bin_metrics,
            "multiclass": multi_metrics,
        }

    def _evaluate_attempted_holdout(self, attempted_df):
        """
        Policy 1 diagnostic evaluation: scores all excluded Attempted rows (Attempted Category != -1)
        using the trained production Binary + Multiclass models without polluting training data.
        """
        if attempted_df is None or len(attempted_df) == 0:
            return {"total_rows": 0, "by_raw_label": {}}

        X_att = self.transformer.transform_df(attempted_df).astype(np.float32)
        prev_bin = getattr(self.binary_model, "n_jobs", None)
        prev_mul = getattr(self.multiclass_model, "n_jobs", None)
        self.binary_model.n_jobs = -1
        self.multiclass_model.n_jobs = -1
        try:
            bin_probs = self.binary_model.predict_proba(X_att)[:, 1]
            multi_probs = self.multiclass_model.predict_proba(X_att)
        finally:
            self.binary_model.n_jobs = prev_bin
            self.multiclass_model.n_jobs = prev_mul

        bin_flag = bin_probs >= Config.DETECTION_THRESHOLD
        best_idx = np.argmax(multi_probs, axis=1)
        multi_conf = multi_probs[np.arange(len(X_att)), best_idx]
        multi_lbl = self.multiclass_model.classes_[best_idx]

        # Apply exact production classification decision logic
        final_is_mal = np.zeros(len(X_att), dtype=bool)
        final_labels = np.full(len(X_att), "Normal", dtype=object)
        for i in range(len(X_att)):
            if bin_flag[i]:
                lbl = str(multi_lbl[i])
                if lbl == "Normal" or float(multi_conf[i]) < self.MULTICLASS_CONFIDENCE_THRESHOLD:
                    if float(bin_probs[i]) >= self.UNCATEGORIZED_BINARY_THRESHOLD:
                        final_is_mal[i] = True
                        final_labels[i] = "Uncategorized Malicious Flow"
                else:
                    final_is_mal[i] = True
                    final_labels[i] = lbl

        summary = {
            "total_rows": int(len(attempted_df)),
            "binary_flagged_count": int(bin_flag.sum()),
            "binary_flagged_pct": round(100.0 * float(bin_flag.mean()), 2),
            "final_malicious_count": int(final_is_mal.sum()),
            "final_malicious_pct": round(100.0 * float(final_is_mal.mean()), 2),
            "by_raw_label": {},
        }
        raw_labels = attempted_df["raw_label"].to_numpy()
        for rlbl in sorted(set(raw_labels.tolist())):
            mask = raw_labels == rlbl
            n = int(mask.sum())
            mal_n = int(final_is_mal[mask].sum())
            pred_vals, pred_cnts = np.unique(final_labels[mask], return_counts=True)
            summary["by_raw_label"][rlbl] = {
                "count": n,
                "flagged_malicious": mal_n,
                "flagged_malicious_pct": round(100.0 * mal_n / max(1, n), 2),
                "predicted_label_breakdown": {str(k): int(v) for k, v in zip(pred_vals, pred_cnts)},
            }
        return summary

    def train_models(self, zip_path=None):
        """
        Trains production Random Forest binary & 6-class models on authentic CNS2022 Improved
        CICIDS2017 (25 live-compatible features) using a leak-free 80/20 stratified split,
        runs genuine Decision Tree & Extra Trees comparative baselines, executes a timestamp-sorted
        chronological 80/20 leakage diagnostic, and evaluates the Policy 1 Attempted holdout.
        """
        print("[*] Loading authentic CNS2022 Improved CICIDS2017 dataset...")
        df, attempted_df, cleaning_audit = load_cns2022_dataset(zip_path=zip_path)
        print(
            f"[+] Loaded {len(df):,} cleaned rows + {len(attempted_df):,} Policy-1 Attempted holdout rows "
            f"({len(FEATURE_COLUMNS)} features)."
        )

        # Primary split: Stratified 80/20 on full attack_category (including rare classes so they appear in test)
        X_raw = df[FEATURE_COLUMNS].to_numpy(dtype=np.float32)
        y_binary = df["label"].to_numpy(dtype=np.int8)
        y_cat = df["attack_category"].to_numpy()

        idx_all = np.arange(len(df))
        idx_train, idx_test = train_test_split(
            idx_all, test_size=0.20, random_state=42, stratify=y_cat
        )

        # Leak-free preprocessing: fit StandardScaler strictly on X_train ONLY
        self.transformer.fit_and_save_array(X_raw[idx_train])
        X_train = self.transformer.transform_array(X_raw[idx_train]).astype(np.float32)
        X_test = self.transformer.transform_array(X_raw[idx_test]).astype(np.float32)
        yb_train, yb_test = y_binary[idx_train], y_binary[idx_test]
        yc_train, yc_test = y_cat[idx_train], y_cat[idx_test]

        # 1. Production Binary Random Forest (retains Heartbleed & Infiltration as label=1)
        print("[*] Training Binary Random Forest on CNS2022 (80% stratified train)...")
        t0 = time.perf_counter()
        self.binary_model = RandomForestClassifier(
            n_estimators=60,
            max_depth=18,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        self.binary_model.fit(X_train, yb_train)
        bin_train_sec = time.perf_counter() - t0
        rf_bin_metrics = _evaluate_binary_model(
            self.binary_model, X_test, yb_test, bin_train_sec, "Random Forest (CNS2022 Production)"
        )

        # 2. Production 6-Class Multiclass Random Forest (excludes rare Heartbleed/Infiltration)
        print("[*] Training 6-Class Multiclass Random Forest on CNS2022...")
        m_tr_mask = np.isin(yc_train, ATTACK_CATEGORIES)
        m_te_mask = np.isin(yc_test, ATTACK_CATEGORIES)
        t0 = time.perf_counter()
        self.multiclass_model = RandomForestClassifier(
            n_estimators=60,
            max_depth=18,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        self.multiclass_model.fit(X_train[m_tr_mask], yc_train[m_tr_mask])
        multi_train_sec = time.perf_counter() - t0
        rf_multi_metrics = _evaluate_multiclass_model(
            self.multiclass_model, X_test[m_te_mask], yc_test[m_te_mask], ATTACK_CATEGORIES
        )
        rf_multi_metrics["training_time_seconds"] = round(float(multi_train_sec), 3)
        rf_multi_metrics["single_flow_latency_ms"] = _measure_single_flow_latency_ms(
            self.multiclass_model, X_test[m_te_mask], n_runs=100
        )

        # Evaluate Binary + Fallback behavior on rare classes (Heartbleed & Infiltration) in test split
        rare_eval = {}
        for rare_lbl in sorted(BINARY_ONLY_RARE_LABELS):
            rmask = yc_test == rare_lbl
            n_r = int(rmask.sum())
            if n_r > 0:
                r_probs = self.binary_model.predict_proba(X_test[rmask])[:, 1]
                detected = int((r_probs >= Config.DETECTION_THRESHOLD).sum())
                rare_eval[rare_lbl] = {
                    "test_support": n_r,
                    "binary_detected": detected,
                    "binary_recall": round(float(detected / n_r), 4),
                    "mean_malicious_prob": round(float(np.mean(r_probs)), 4),
                }

        # 3. Genuine Comparative Baselines: Decision Tree & Extra Trees (Binary, same leak-free split)
        print("[*] Benchmarking Decision Tree & Extra Trees baselines...")
        t0 = time.perf_counter()
        dt_model = DecisionTreeClassifier(
            max_depth=16, min_samples_leaf=2, class_weight="balanced", random_state=42
        )
        dt_model.fit(X_train, yb_train)
        dt_train_sec = time.perf_counter() - t0
        dt_metrics = _evaluate_binary_model(dt_model, X_test, yb_test, dt_train_sec, "Decision Tree")

        t0 = time.perf_counter()
        et_model = ExtraTreesClassifier(
            n_estimators=60,
            max_depth=18,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        et_model.fit(X_train, yb_train)
        et_train_sec = time.perf_counter() - t0
        et_metrics = _evaluate_binary_model(et_model, X_test, yb_test, et_train_sec, "Extra Trees Classifier")

        # 4. Save compressed production models (set n_jobs=1 for low-overhead live inference)
        os.makedirs(Config.MODEL_DIR, exist_ok=True)
        self.binary_model.n_jobs = 1
        self.multiclass_model.n_jobs = 1
        joblib.dump(self.binary_model, self.model_path, compress=3)
        joblib.dump(self.multiclass_model, self.multiclass_model_path, compress=3)
        bin_kb = round(os.path.getsize(self.model_path) / 1024.0, 1)
        mul_kb = round(os.path.getsize(self.multiclass_model_path) / 1024.0, 1)
        scaler_kb = round(os.path.getsize(self.transformer.scaler_path) / 1024.0, 1)
        print(
            f"[+] Saved production models: binary={bin_kb} KB, multiclass={mul_kb} KB, scaler={scaler_kb} KB"
        )

        # 5. Secondary Leakage Diagnostic: Chronological 80/20 Holdout
        print("[*] Running per-class chronological 80/20 leakage diagnostic...")
        chrono_audit = self._run_chronological_leakage_audit(df)

        # 6. Policy 1 Diagnostic: Score Excluded Attempted Holdout Rows
        print("[*] Evaluating Policy-1 Attempted holdout rows...")
        attempted_eval = self._evaluate_attempted_holdout(attempted_df)

        benchmarks = {
            "summary": {
                "evaluation_date": time.strftime("%Y-%m-%d %H:%M:%S"),
                "dataset": "CNS2022 Improved CICIDS2017 (GintsEngelen/CICFlowMeter @ 4dd5319)",
                "split_primary": "Stratified 80/20 holdout (post-deduplication, train-only StandardScaler)",
                "split_secondary_leakage_audit": "Per-class timestamp-ordered chronological 80/20 holdout",
                "total_clean_samples": int(len(df)),
                "train_samples": int(len(idx_train)),
                "test_samples": int(len(idx_test)),
                "feature_count": len(FEATURE_COLUMNS),
                "feature_columns": list(FEATURE_COLUMNS),
                "model_disk_sizes_kb": {
                    "binary_rf_kb": bin_kb,
                    "multiclass_rf_kb": mul_kb,
                    "scaler_kb": scaler_kb,
                },
                "live_pcap_replay_status": "Pending — PCAP replay gate required before claiming validated live detection parity",
            },
            "cleaning_audit": cleaning_audit,
            "random_forest": {
                "model_name": "Random Forest (CNS2022 Production)",
                "binary": rf_bin_metrics,
                "multiclass": rf_multi_metrics,
                "rare_binary_only_evaluation": rare_eval,
            },
            "decision_tree": dt_metrics,
            "extra_trees": et_metrics,
            "chronological_leakage_diagnostic": chrono_audit,
            "attempted_holdout_diagnostic": attempted_eval,
        }

        bench_path = os.path.join(Config.DATA_DIR, "evaluation_benchmarks.json")
        with open(bench_path, "w", encoding="utf-8") as f:
            json.dump(benchmarks, f, indent=2)
        print(f"[+] Saved authentic CNS2022 benchmark report to {bench_path}")
        return benchmarks

    def classify_flow(self, flow_dict):
        """
        Classifies a single live network flow record using the 25-feature CNS2022 schema.
        Single predict_proba() pass per model (no redundant predict() call).
        """
        if self.binary_model is None or self.multiclass_model is None:
            self.load_models()
            if self.binary_model is None or self.multiclass_model is None:
                raise RuntimeError(
                    "Compatible 25-feature models are not loaded. Run train_models.py to train on CNS2022."
                )

        start_time = time.perf_counter()
        X_trans = self.transformer.transform_dict(flow_dict)

        # Binary prediction & probabilities (single pass)
        probs = self.binary_model.predict_proba(X_trans)[0]
        malicious_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
        is_malicious = malicious_prob >= Config.DETECTION_THRESHOLD

        if is_malicious:
            # Multiclass category classification (single predict_proba pass)
            cat_probs = self.multiclass_model.predict_proba(X_trans)[0]
            best_idx = int(np.argmax(cat_probs))
            cat_conf = float(cat_probs[best_idx])
            cat_label = str(self.multiclass_model.classes_[best_idx])

            if cat_label == "Normal" or cat_conf < self.MULTICLASS_CONFIDENCE_THRESHOLD:
                # Preserve high-confidence rare/novel binary alerts (e.g. Heartbleed, Infiltration)
                if malicious_prob >= self.UNCATEGORIZED_BINARY_THRESHOLD:
                    predicted_label = "Uncategorized Malicious Flow"
                    confidence = malicious_prob
                else:
                    is_malicious = False
                    predicted_label = "Normal"
                    confidence = float(probs[0])
            else:
                predicted_label = cat_label
                confidence = cat_conf
        else:
            predicted_label = "Normal"
            confidence = float(probs[0])

        latency_ms = (time.perf_counter() - start_time) * 1000.0

        severity_map = {
            "Normal": "Info",
            "PortScan": "Medium",
            "Brute Force": "High",
            "Web Attack": "High",
            "DoS / DDoS": "Critical",
            "Botnet": "Critical",
            "Uncategorized Malicious Flow": "High",
            "Anomaly": "Medium",
        }
        severity = severity_map.get(predicted_label, "Medium" if is_malicious else "Info")

        return {
            "is_malicious": bool(is_malicious),
            "predicted_label": predicted_label,
            "confidence": round(confidence, 4),
            "anomaly_score": round(malicious_prob, 4),
            "latency_ms": round(latency_ms, 3),
            "severity": severity,
        }
