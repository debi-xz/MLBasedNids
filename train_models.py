"""
Trains the production CNS2022 Improved CICIDS2017 Random Forest models, runs the
chronological leakage diagnostic, evaluates Policy-1 Attempted holdout rows, and
benchmarks Decision Tree & Extra Trees baselines on the exact same leak-free split.
"""
from core.ml_engine import MLEngine


def main():
    engine = MLEngine()
    benchmarks = engine.train_models()
    rf_b = benchmarks["random_forest"]["binary"]
    rf_m = benchmarks["random_forest"]["multiclass"]
    ch_b = benchmarks["chronological_leakage_diagnostic"]["binary"]
    print("\n=== CNS2022 PRODUCTION SUMMARY ===")
    print(
        f"Stratified 80/20 Binary RF : Acc={rf_b['accuracy']:.4f} Prec={rf_b['precision']:.4f} "
        f"Rec={rf_b['recall']:.4f} F1={rf_b['f1_score']:.4f} AUC={rf_b['roc_auc']:.4f}"
    )
    print(
        f"Stratified 80/20 6-Class RF: Acc={rf_m['accuracy']:.4f} "
        f"Macro-F1={rf_m['f1_macro']:.4f} Weighted-F1={rf_m['f1_weighted']:.4f}"
    )
    print(
        f"Chronological 80/20 Bin RF : Acc={ch_b['accuracy']:.4f} Prec={ch_b['precision']:.4f} "
        f"Rec={ch_b['recall']:.4f} F1={ch_b['f1_score']:.4f} AUC={ch_b['roc_auc']:.4f}"
    )


if __name__ == "__main__":
    main()
