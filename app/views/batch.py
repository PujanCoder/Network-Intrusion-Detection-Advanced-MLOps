"""Batch CSV scoring with validation, summary and downloadable results."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from app.components import charts, ui
from app.services import data_service, model_loader, prediction_service


def _render_validation_error(exc: prediction_service.BatchValidationError) -> None:
    st.error(str(exc))
    if exc.missing_columns:
        st.caption("Missing model features:")
        st.code(", ".join(exc.missing_columns), language="text")


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "Batch traffic detection",
        "Upload a CSV of CICIDS2017 flow records and score every row with the committed model. Column order "
        "does not matter, but the full 78-feature schema is required — the app never guesses, reorders silently "
        "or zero-fills a whole column. Rows with non-numeric values are reported, not scored.",
        kicker="Inference",
    )

    predictor = model_loader.require_model()

    with st.container(border=True):
        ui.section("Upload", "CSV · max 20 MB and 50 000 rows")
        upload = st.file_uploader("Flow records (CSV)", type=["csv"], label_visibility="collapsed")
        downloads = data_service.download_frames()
        cols = st.columns(len(downloads) or 1)
        if "sample_flows.csv" in downloads:
            cols[0].download_button(
                "Download 20 labelled sample rows",
                data=downloads["sample_flows.csv"],
                file_name="sample_flows.csv",
                mime="text/csv",
                width="stretch",
            )
        if "feature_template.csv" in downloads:
            cols[-1].download_button(
                "Download empty feature template",
                data=downloads["feature_template.csv"],
                file_name="feature_template.csv",
                mime="text/csv",
                width="stretch",
            )

    if upload is None:
        st.info(
            "No file selected. The sample CSV contains real BENIGN and DDoS flows from the training capture, "
            "so it is the quickest way to see the pipeline working end to end."
        )
        return

    try:
        frame = prediction_service.read_upload(upload.getvalue(), name=upload.name)
    except prediction_service.BatchValidationError as exc:
        _render_validation_error(exc)
        return

    st.caption(f"Parsed `{upload.name}` · {len(frame):,} rows · {len(frame.columns)} columns.")

    try:
        results, report = prediction_service.predict_batch(predictor, frame)
    except prediction_service.BatchValidationError as exc:
        _render_validation_error(exc)
        return

    counts = prediction_service.summary_counts(results)
    accuracy = None
    if "correct" in results:
        accuracy = float(results["correct"].mean())

    ui.kpi_grid(
        [
            ("Rows scored", f"{counts['total']:,}", f"{report.total_rows:,} rows uploaded", "info"),
            ("Benign", f"{counts['benign']:,}", ui.pct(counts["benign"] / max(counts["total"], 1)) + " of scored rows", "ok"),
            ("Attacks", f"{counts['attacks']:,}", ui.pct(counts["attacks"] / max(counts["total"], 1)) + " of scored rows", "attack"),
            ("Rows rejected", f"{report.invalid_rows:,}", "non-numeric feature values", "warn" if report.invalid_rows else "muted"),
            ("Labels present", "yes" if report.label_column_present else "no", "accuracy compared when a Label column exists", "info"),
            ("Accuracy on file", ui.pct(accuracy) if accuracy is not None else "—", "vs the uploaded Label column", "ok" if accuracy is not None else "muted"),
        ]
    )

    for note in report.notes:
        st.caption(f"· {note}")

    left, right = st.columns([1, 1.3], gap="large")
    with left:
        ui.section("Prediction split", "scored rows")
        charts.render(
            charts.donut(
                ["BENIGN", "DDoS"],
                [counts["benign"], counts["attacks"]],
                [ui.BENIGN_COLOR, ui.ATTACK_COLOR],
                height=280,
            )
        )
    with right:
        ui.section("Confidence distribution", "max class probability")
        if results["confidence"].notna().any():
            charts.render(
                charts.histogram(
                    results["confidence"].dropna().tolist(),
                    ui.CYAN,
                    height=280,
                    xlabel="confidence",
                )
            )
        else:
            st.info("This estimator does not expose probabilities.")

    ui.section("Results", "first 500 rows")
    preview_columns = [
        column
        for column in ["prediction", "confidence", "proba_attack", "actual_label", "correct"]
        if column in results.columns
    ]
    preview = results[preview_columns + [c for c in results.columns if c not in preview_columns]]
    st.dataframe(preview.head(500), width="stretch", hide_index=True, height=320)

    st.download_button(
        "Download predictions as CSV",
        data=prediction_service.results_csv(results),
        file_name="ndr_predictions.csv",
        mime="text/csv",
        type="primary",
    )

    if report.invalid_rows:
        with st.expander(f"{report.invalid_rows:,} rejected row(s)", expanded=False):
            rejected = prediction_service.rejections_frame(predictor, frame)
            st.dataframe(rejected.head(200), width="stretch", hide_index=True)
            st.download_button(
                "Download rejected rows",
                data=rejected.to_csv(index=False).encode("utf-8"),
                file_name="ndr_rejected_rows.csv",
                mime="text/csv",
            )

    with st.expander("How the batch was scored"):
        st.markdown(
            f"""
* Every row is reindexed to the recorded `feature_order` ({len(predictor.feature_order)} columns).
* `±inf` and empty cells are scored as `0.0` — the model's documented substitution, {report.substituted_cells:,} cell(s) here.
* Rows with a non-numeric value in a model column are excluded ({report.invalid_rows:,} row(s)) and listed above.
* One `ColumnTransformer.transform` call and one `predict_proba` call are made for the whole batch.
            """
        )
