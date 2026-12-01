"""Overview: what the project is, on what data, with which model, at what accuracy."""

from __future__ import annotations

import streamlit as st

from app.components import charts, ui
from app.services import data_service, drift_service, metrics_service, model_loader


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "Network Intrusion Detection & Advanced MLOps Platform",
        "CICIDS2017 flow classification with a reproducible DVC/MLflow pipeline. Every number on this "
        "page is read from an artefact the pipeline produced — dataset profiles, evaluation reports and "
        "the committed model bundle — never from a hardcoded value.",
    )

    predictor, error = model_loader.load_model()
    totals = data_service.dataset_totals()
    ddos = data_service.ddos_file_stats()
    best = metrics_service.best_model_name()
    test = metrics_service.test_metrics()
    drift = drift_service.drift_summary()

    state = [
        (f"model · {ui.estimator_name(predictor.estimator)}" if predictor else "model · unavailable", "ok" if predictor else "bad"),
        (f"dataset profile · {totals['files']} files" if totals["files"] else "dataset profile · missing", "ok" if totals["files"] else "warn"),
        (
            "drift · not detected" if (drift["available"] and drift["drifted_columns"] == 0) else
            ("drift · detected" if drift["available"] else "drift report · missing"),
            "ok" if (drift["available"] and drift["drifted_columns"] == 0) else ("warn" if drift["available"] else "muted"),
        ),
        ("inference · local, no external API", "info"),
    ]
    ui.pills(state)

    if error:
        st.warning(f"The CICIDS model is not loadable in this environment: {error}", icon="⚠️")

    ui.kpi_grid(
        [
            ("Dataset records", f"{totals['rows']:,}", f"{totals['files']} CICIDS2017 captures · {totals['columns']} columns", "info"),
            ("Training capture", f"{ddos.get('rows', 0):,}", "Friday Working Hours Afternoon · DDoS", "violet"),
            ("Benign share", ui.pct(ddos.get("benign_share")), "of the training capture", "ok"),
            ("Attack share", ui.pct(ddos.get("attack_share")), "DDoS flows in the training capture", "attack"),
            ("Selected model", best or "—", "highest validation F1 (see Model comparison)", "info"),
            ("Test F1 (DDoS)", f"{test.get('f1_score', 0):.5f}" if test else "—", "held-out test split", "ok"),
        ]
    )

    left, right = st.columns([1, 1.35], gap="large")
    with left:
        ui.section("Class balance", "training capture")
        labels = ddos.get("labels", {})
        if labels:
            names = sorted(labels, key=lambda name: (name.upper() != "BENIGN", name))
            colours = [ui.BENIGN_COLOR if name.upper() == "BENIGN" else ui.ATTACK_COLOR for name in names]
            charts.render(
                charts.donut(names, [labels[n] for n in names], colours, height=290),
                "Counts come from reports/dataset_profile.json, produced by the profiling stage.",
            )
        else:
            st.info("No dataset profile is committed, so the class balance cannot be shown.")

    with right:
        ui.section("Captures in the pipeline", "profiled files")
        summary = data_service.dataset_summary()
        if not summary.empty:
            table = summary.copy()
            if "schema_consistent" in table:
                table["schema_consistent"] = table["schema_consistent"].map({True: "yes", False: "no"})
            st.dataframe(
                table.rename(columns={"file": "capture", "rows": "rows", "columns": "columns", "schema_consistent": "schema consistent"}),
                width="stretch",
                hide_index=True,
                height=290,
            )
        else:
            st.info("reports/dataset_summary.csv is not present.")

    ui.section("Model in service", "artefact facts")
    with st.container(border=True):
        if predictor is None:
            st.error(
                "No model is loaded. Restore `models/best_model.joblib` and `models/preprocessor.joblib` "
                "(they are committed to this repository) and reload the page."
            )
        else:
            cols = st.columns(4)
            cols[0].metric("Estimator", ui.estimator_name(predictor.estimator))
            cols[1].metric("Input features", f"{len(predictor.feature_order)} → {len(predictor.model_features or [])}")
            cols[2].metric("Classes", " · ".join(predictor.classes))
            cols[3].metric("Artefact version", predictor.version.split(":")[-1][:12])
            st.caption(
                f"Model file `models/best_model.joblib`, preprocessor bundle `models/preprocessor.joblib`. "
                f"Loaded at {predictor.loaded_at}. Version is a SHA-256 prefix of both artefacts, so replacing "
                "either file changes it."
            )

    ui.section("MLOps pipeline", "verified stage by stage")
    with st.container(border=True):
        st.markdown(
            "The batch pipeline (`dvc.yaml` → `src/pipelines/pipeline.py`) is nine stages: ingestion, cleaning, "
            "splitting, IQR outlier handling, Evidently drift validation, feature transformation, transformation "
            "validation, model training and evaluation with MLflow tracking. The **MLOps pipeline** page checks "
            "each stage against the artefacts it left behind; nothing is marked complete on trust."
        )
        st.caption("Open **MLOps pipeline** in the sidebar to see each stage checked against its artefact.")

    ui.footer(
        [
            "Decision support, not prevention: this is a machine-learning demonstration on CICIDS2017, not a production IPS.",
            "Models were pickled with scikit-learn 1.8.0; this environment runs 1.9.1, which emits an "
            "InconsistentVersionWarning on load. Predictions are verified against labelled rows in the test suite.",
        ]
    )
