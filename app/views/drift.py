"""Data drift monitoring built on the Evidently report the pipeline produced."""

from __future__ import annotations

import streamlit as st

from app.components import charts, ui
from app.services import drift_service


def render() -> None:
    ui.inject_theme()
    summary = drift_service.drift_summary()

    ui.hero(
        "Data drift monitoring",
        "The pipeline compares the training split (reference) with the test split (current) using Evidently "
        "0.7 and writes a self-contained HTML report. This page reads the report's embedded payload, so the "
        "verdict and per-feature scores below are the ones the pipeline actually computed.",
        kicker="Monitoring",
    )

    if not summary["available"]:
        st.warning(
            f"Drift results are unavailable: {summary['reason']}\n\n"
            "Regenerate the report with `dvc repro` (stage `ml_pipeline`) — no drift verdict is shown rather "
            "than a placeholder.",
            icon="⚠️",
        )
        return

    drifted = drift_service.drifted_frame(summary)
    verdict_state = "ok" if summary["drifted_columns"] == 0 else "warn"
    ui.verdict(
        "dataset drift",
        summary["dataset_drift"] or "unknown",
        summary["dataset_drift_label"] or "",
        verdict_state,
    )

    ui.kpi_grid(
        [
            ("Columns analysed", f"{summary['columns']}", "numeric flow features", "info"),
            ("Drifted columns", f"{summary['drifted_columns']}", "above the per-column test threshold", "ok" if summary["drifted_columns"] == 0 else "warn"),
            ("Share drifted", ui.pct((summary["share"] or 0) / 100, 2) if summary["share"] is not None else "—", "of analysed columns", "muted"),
            ("Statistical tests", f"{len(summary['stat_tests'])}", ", ".join(summary["stat_tests"]) or "—", "violet"),
            ("Report size", f"{summary['bytes'] / 1_048_576:.1f} MB", "self-contained HTML", "muted"),
        ]
    )

    left, right = st.columns([1.25, 1], gap="large")

    with left:
        ui.section("Feature drift scores", "highest first")
        table = summary["table"]
        st.dataframe(
            table.head(25).style.format({"drift_score": "{:.6f}"}),
            width="stretch",
            hide_index=True,
            height=360,
        )
        st.caption(
            f"{summary.get('title') or ''} Scores are the normed Wasserstein / Jensen-Shannon distance used by "
            "Evidently for each column type."
        )

    with right:
        ui.section("Score distribution", "all columns")
        charts.render(
            charts.histogram(
                table["drift_score"].dropna().astype(float).tolist(),
                ui.CYAN,
                height=250,
                xlabel="drift score",
            )
        )
        ui.section("Drifted features", "flagged by Evidently")
        if drifted.empty:
            st.success("No feature crossed its drift threshold.", icon="✅")
        else:
            st.dataframe(drifted, width="stretch", hide_index=True, height=200)

    report = drift_service.report_download()
    if report:
        st.download_button(
            "Download the full Evidently report (HTML)",
            data=report,
            file_name="data_drift_report.html",
            mime="text/html",
        )

    with st.expander("How this comparison is produced"):
        st.markdown(
            """
1. `src/features/data_preprocessing.py::validate_data_drift` builds an Evidently `DataDriftPreset` report
   with the training split as reference and the test split as current data.
2. `src/pipelines/pipeline.py` saves it to `reports/data_drift_report.html` (DVC tracks the stage, not the
   HTML, so the file is regenerated rather than versioned).
3. This page bracket-matches the report's `metric_<id>` JSON payload and reads the verdict counters and the
   per-column table. If the layout ever changes, the page reports that it cannot parse the report instead of
   showing stale or invented numbers.
            """
        )

    ui.footer(
        [
            "Reference = training split, current = test split, both from the same capture: low drift here means "
            "the split is representative, not that production traffic is stable.",
        ]
    )
