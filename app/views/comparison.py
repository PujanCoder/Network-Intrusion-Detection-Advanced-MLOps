"""Model comparison across the three trained candidates."""

from __future__ import annotations

import streamlit as st

from app.components import charts, ui
from app.services import metrics_service


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "Model comparison",
        "Logistic Regression, Decision Tree and Random Forest, trained on the same transformed features with "
        "the same split. Validation metrics come from `reports/training_results.json`; the MLflow run table "
        "comes from `reports/model_evaluation/model_comparison.csv`.",
        kicker="Evaluation",
    )

    table = metrics_service.algorithm_table()
    if table.empty:
        st.error("`reports/training_results.json` is missing or has no validation metrics; nothing to compare.")
        st.stop()

    best = metrics_service.best_model_name()
    ui.kpi_grid(
        [
            ("Candidates", f"{len(table)}", "algorithms trained", "info"),
            (
                "Best validation F1",
                f"{table['f1 (DDoS)'].max():.5f}",
                f"{table.iloc[0]['algorithm']}",
                "ok",
            ),
            ("Selected", best or "—", "highest validation F1", "violet"),
            (
                "F1 spread",
                f"{(table['f1 (DDoS)'].max() - table['f1 (DDoS)'].min()):.5f}",
                "best minus worst candidate",
                "muted",
            ),
        ]
    )

    ui.section("Validation metrics", "same split, same features")
    st.dataframe(
        table.style.format({c: "{:.6f}" for c in table.columns if c != "algorithm"}).highlight_max(
            subset=[c for c in table.columns if c != "algorithm"], color="#12324a"
        ),
        width="stretch",
        hide_index=True,
    )

    metrics = ["accuracy", "precision (DDoS)", "recall (DDoS)", "f1 (DDoS)"]
    charts.render(
        charts.grouped_bar(
            table["algorithm"].tolist(),
            {metric: table[metric].tolist() for metric in metrics},
            {
                "accuracy": ui.CYAN,
                "precision (DDoS)": ui.VIOLET,
                "recall (DDoS)": ui.GREEN,
                "f1 (DDoS)": ui.AMBER,
            },
            height=360,
        ),
        "Y axis is truncated to the observed range on purpose: every candidate is above 0.999, and a 0–1 axis "
        "would hide the difference between them.",
    )

    runs = metrics_service.model_comparison()
    if not runs.empty:
        ui.section("Tracked runs", "MLflow, from model_comparison.csv")
        st.dataframe(
            runs.style.format({c: "{:.6f}" for c in ("accuracy", "precision", "recall", "f1_score", "roc_auc") if c in runs}),
            width="stretch",
            hide_index=True,
        )
        st.caption(
            "Six runs are listed because each candidate was registered twice (the pipeline re-registers the "
            "winning model). Runs are labelled by matching their metric vector to `training_results.json`; "
            "unmatched rows stay as `registered run` rather than being guessed."
        )
    else:
        st.info("No MLflow run comparison file is committed.")

    ui.section("What the comparison says", "interpretation")
    with st.container(border=True):
        st.markdown(
            f"""
* **{best}** wins on validation F1, and it is the artefact committed to `models/best_model.joblib`.
* The margin over the Decision Tree is small (≈0.0001 F1) because the DDoS capture is close to separable;
  a more demanding multi-class corpus would separate the candidates far more clearly.
* Logistic Regression is the cheapest to serve but has the lowest recall — it misses more attacks, which is
  the error that matters most in intrusion detection.
* Training hyperparameters are pinned in `params.yaml`; changing them and re-running `dvc repro` will
  regenerate both JSON reports and this table.
            """
        )

    ui.footer(
        [
            "Metrics are validation-split numbers from the pipeline run that produced the committed artefacts.",
            "No metric here is recomputed in the browser, and no run is re-trained on page load.",
        ]
    )
