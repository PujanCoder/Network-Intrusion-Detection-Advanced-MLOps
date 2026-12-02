"""Network Intrusion Detection & Advanced MLOps Platform — Streamlit console.

Entry point for Streamlit Community Cloud:

    streamlit run app/streamlit_app.py

All scoring is local. The app loads the committed artefacts in ``models/`` through
``src.serving.predictor`` (the same module the FastAPI service uses), reads the
reports in ``reports/``, and needs no MLflow server, DagsHub token, MongoDB
instance or external API.
"""

from __future__ import annotations

import streamlit as st

from app.components import ui
from app.services import config, drift_service, metrics_service, model_loader

st.set_page_config(
    page_title="Network Intrusion Detection · MLOps",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        "Get Help": "https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps",
        "Report a bug": "https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps/issues",
        "About": "CICIDS2017 network intrusion detection with a DVC + MLflow pipeline. "
        "Demonstration project — not a production intrusion prevention system.",
    },
)


def _sidebar() -> None:
    predictor, error = model_loader.load_model()
    st.logo("app/assets/logo.svg", size="large", link="https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps")
    with st.sidebar:
        st.markdown(
            """
            <div style="display:flex;align-items:center;gap:0.6rem;margin-bottom:0.2rem;">
              <div style="font-size:1.6rem;">🛡️</div>
              <div>
                <div style="font-size:0.95rem;font-weight:700;color:#e8eefc;letter-spacing:-0.01em;">
                  NDR // Sentinel
                </div>
                <div style="font-size:0.68rem;letter-spacing:0.18em;text-transform:uppercase;color:#64748b;">
                  Intrusion detection console
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.divider()
        if predictor is not None:
            st.markdown(ui.pill(f"model online · {ui.estimator_name(predictor.estimator)}", "ok"), unsafe_allow_html=True)
            st.caption(
                f"{len(predictor.feature_order)} inputs → {len(predictor.model_features or [])} features · "
                f"classes {', '.join(predictor.classes)}"
            )
        else:
            st.markdown(ui.pill("model offline", "bad"), unsafe_allow_html=True)
            st.caption(error or "artefacts not found")

        drift = drift_service.drift_summary()
        if drift["available"]:
            st.markdown(
                ui.pill(
                    "drift · none" if drift["drifted_columns"] == 0 else f"drift · {drift['drifted_columns']} features",
                    "ok" if drift["drifted_columns"] == 0 else "warn",
                ),
                unsafe_allow_html=True,
            )
        best = metrics_service.best_model_name()
        test = metrics_service.test_metrics()
        if best and test:
            st.caption(f"selected: **{best}** · test F1 {test.get('f1_score', 0):.5f}")

        st.divider()
        st.caption(
            "Local inference only. No MLflow server, DagsHub token, MongoDB or external AI API is contacted."
        )
        st.link_button(
            "Repository",
            "https://github.com/PujanCoder/Network-Intrusion-Detection-Advanced-MLOps",
            width="stretch",
        )


def main() -> None:
    _sidebar()

    from app.views import batch, comparison, drift, live, mlops, overview, performance, single

    navigation = st.navigation(
        {
            "Live": [
                st.Page(live.render, title="Live monitoring", url_path="live"),
            ],
            "Monitor": [
                st.Page(overview.render, title="Overview", url_path="overview", default=True),
                st.Page(performance.render, title="Model performance", url_path="performance"),
                st.Page(comparison.render, title="Model comparison", url_path="comparison"),
                st.Page(drift.render, title="Data drift", url_path="drift"),
            ],
            "Detect": [
                st.Page(single.render, title="Single flow", url_path="single-flow"),
                st.Page(batch.render, title="Batch CSV", url_path="batch"),
            ],
            "Platform": [
                st.Page(mlops.render, title="MLOps pipeline", url_path="mlops"),
            ],
        }
    )
    navigation.run()

    if not config.BEST_MODEL_PATH.is_file():
        st.sidebar.error("`models/best_model.joblib` is missing from this deployment.")


main()
