"""Model loading for the Streamlit demo.

The scoring contract lives in ``src.serving.predictor`` — the same module the
production API uses. This wrapper only adds Streamlit caching and turns the
module's "loaded / reason" state into something a page can render. No
preprocessing is duplicated here.
"""

from __future__ import annotations

import logging
from typing import Any

import streamlit as st

from app.services import config

# Imported lazily inside the cached function: streamlit re-runs this module on
# every interaction, and importing sklearn at module import time would slow the
# first paint for every page.
log = logging.getLogger(__name__)


@st.cache_resource(show_spinner=False)
def load_model() -> tuple[Any, str | None]:
    """Return ``(Predictor, error)``. Cached for the lifetime of the server process."""

    from src.serving.predictor import load_predictor

    return load_predictor()


def get_model_or_none() -> tuple[Any, str | None]:
    return load_model()


def model_state() -> dict[str, Any]:
    """Artefact + contract facts for the UI (never raises)."""

    from src.serving.predictor import predictor_state

    predictor, error = load_model()
    state = predictor_state()
    state["error"] = error or state.get("error")
    state["sample_flows"] = config.SAMPLE_FLOWS_PATH.is_file()
    state["input_features"] = list(predictor.feature_order) if predictor else state.get("feature_order") or []
    state["threshold_hint"] = "argmax over the predicted class probabilities (no operating threshold)"
    return state


def require_model() -> Any:
    """Return the predictor or stop the page with the real reason it is absent."""

    predictor, error = load_model()
    if predictor is None:
        st.error(
            "**The CICIDS2017 model could not be loaded.**\n\n"
            f"`{error or 'unknown error'}`\n\n"
            "Scoring is disabled rather than simulated. Restore the artefacts with "
            "`python scripts/fetch_models.py` (or `dvc pull models/`) and reload."
        )
        st.stop()
    return predictor
