"""Performance of the selected model, straight from the evaluation artefacts."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.components import charts, ui
from app.services import metrics_service


def render() -> None:
    ui.inject_theme()
    evaluation = metrics_service.evaluation_results()
    test = metrics_service.test_metrics()

    ui.hero(
        "Model performance",
        "Held-out test metrics for the selected model, read from "
        "`reports/model_evaluation/evaluation_results.json`. The test split was never used for training "
        "or for model selection, so these numbers are an honest estimate on the Friday DDoS capture.",
        kicker="Evaluation",
    )

    if not evaluation:
        st.error(
            "`reports/model_evaluation/evaluation_results.json` is missing, so no metrics can be shown. "
            "Re-run the pipeline (`dvc repro` or `python -m src.pipelines.pipeline`) to regenerate it."
        )
        st.stop()

    ui.kpi_grid(
        [
            ("Accuracy", f"{test.get('accuracy', 0):.5f}", "test split", "ok"),
            ("Precision (DDoS)", f"{test.get('precision', 0):.5f}", "of flagged flows are attacks", "info"),
            ("Recall (DDoS)", f"{test.get('recall', 0):.5f}", "of attacks are flagged", "info"),
            ("F1 (DDoS)", f"{test.get('f1_score', 0):.5f}", "harmonic mean", "violet"),
            ("ROC AUC", f"{test.get('roc_auc', 0):.5f}", "ranking quality", "ok"),
            ("Best model", metrics_service.best_model_name() or "—", "from training_results.json", "info"),
        ]
    )

    matrix = metrics_service.confusion_matrix()
    names = metrics_service.class_names()
    left, right = st.columns([1, 1.1], gap="large")

    with left:
        ui.section("Confusion matrix", "counts on the test split")
        if matrix:
            charts.render(charts.heatmap(matrix, names, names, height=320))
            tn, fp = matrix[0][0], matrix[0][1] if len(matrix[0]) > 1 else 0
            fn, tp = matrix[1][0], matrix[1][1] if len(matrix) > 1 else 0
            st.caption(
                f"True negatives {tn:,} · false positives {fp:,} · false negatives {fn:,} · true positives {tp:,}. "
                f"False-positive rate {ui.pct(fp / max(fp + tn, 1), 4)}."
            )
        else:
            st.info("No confusion matrix in the evaluation report.")

    with right:
        ui.section("Per-class scores", "classification report")
        report = metrics_service.classification_report_frame()
        if not report.empty:
            st.dataframe(
                report.style.format(
                    {c: "{:.5f}" for c in ("precision", "recall", "f1-score") if c in report},
                    na_rep="—",
                ),
                width="stretch",
                hide_index=True,
            )
            charts.render(
                charts.grouped_bar(
                    report["class"].tolist(),
                    {
                        "precision": report["precision"].tolist(),
                        "recall": report["recall"].tolist(),
                        "f1-score": report["f1-score"].tolist(),
                    },
                    {"precision": ui.CYAN, "recall": ui.VIOLET, "f1-score": ui.GREEN},
                    height=250,
                )
            )
        else:
            st.info("No classification report in the evaluation report.")

    ui.section("Provenance", "where these numbers come from")
    with st.container(border=True):
        cols = st.columns(3)
        cols[0].metric("MLflow run", str(evaluation.get("best_run_id", "—"))[:12])
        cols[1].metric("Registered model", str(evaluation.get("model_uri", "—")).replace("models:/", "")[:12])
        validation = metrics_service.serving_validation()
        cols[2].metric("Feature contract", "ok" if validation.get("ok") else "unchecked")
        st.caption(
            "Selection used validation F1 across the three candidates; the test metrics above are reported "
            "after selection. `reports/serving_validation.json` proves the served preprocessor emits exactly "
            f"{validation.get('n_model_features', '—')} features in the estimator's recorded order "
            f"({validation.get('n_preprocessor_features', '—')} inputs)."
        )

    ui.footer(
        [
            "CICIDS2017 Friday Afternoon DDoS is a near-separable capture; scores above 0.999 are expected and "
            "should not be read as real-world detection quality.",
            "Rendered from committed JSON artefacts only — no metric is recomputed in the browser.",
        ]
    )
