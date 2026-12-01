"""Single-flow scoring against the committed CICIDS2017 bundle."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from app.components import charts, ui
from app.services import data_service, model_loader, prediction_service

_KEY_PREFIX = "feat::"


def _state_key(name: str) -> str:
    return f"{_KEY_PREFIX}{name}"


def _set_values(values: dict[str, float]) -> None:
    for name, value in values.items():
        st.session_state[_state_key(name)] = float(value)


def _clear_values(features: list[str]) -> None:
    for name in features:
        st.session_state[_state_key(name)] = 0.0


def _collect(predictor) -> dict[str, float]:
    return {name: float(st.session_state.get(_state_key(name), 0.0)) for name in predictor.feature_order}


def _render_inputs(predictor) -> None:
    grouped: dict[str, list[str]] = {}
    for name in predictor.feature_order:
        grouped.setdefault(prediction_service.group_for(name), []).append(name)

    ordered_groups = [g for g in prediction_service.FEATURE_GROUPS if g in grouped]
    ordered_groups += [g for g in grouped if g not in ordered_groups]

    for index, group in enumerate(ordered_groups):
        with st.expander(f"{group} · {len(grouped[group])} features", expanded=index == 0):
            columns = st.columns(3)
            for position, name in enumerate(grouped[group]):
                with columns[position % 3]:
                    key = _state_key(name)
                    defaults = {} if key in st.session_state else {"value": 0.0}
                    st.number_input(
                        name,
                        step=1.0,
                        format="%.4f",
                        key=key,
                        help=f"Training column `{name}` (CICIDS2017).",
                        **defaults,
                    )


def _result_card(result: dict, predictor) -> None:
    label = result["label"]
    is_attack = result["is_attack"]
    confidence = result["confidence"]
    proba_attack = result["proba_attack"]

    state = "attack" if is_attack else "ok"
    meta = (
        f"confidence {confidence:.4f} · P(attack) {proba_attack:.4f}"
        if confidence is not None and proba_attack is not None
        else "the model exposes no probability for this input"
    )
    ui.verdict("prediction", label, meta, state)

    left, right = st.columns([1, 1], gap="large")
    with left:
        ui.section("Probability", "predict_proba")
        if proba_attack is None:
            st.caption("This estimator does not implement `predict_proba`; only the label is available.")
        else:
            table = pd.DataFrame(
                {
                    "class": predictor.classes,
                    "probability": [1 - proba_attack, proba_attack][: len(predictor.classes)],
                }
            )
            st.dataframe(table.style.format({"probability": "{:.4f}"}), width="stretch", hide_index=True)
    with right:
        ui.section("Input coverage", "blank fields")
        blanks = result["blank_features"]
        st.metric("Features provided", f"{result['provided_features']} / {result['total_features']}")
        if blanks:
            st.caption(
                "Left at 0.0 (the model's documented substitution for an undefined rate): "
                + ", ".join(blanks[:12])
                + (f" (+{len(blanks) - 12} more)" if len(blanks) > 12 else "")
            )
        else:
            st.caption("All 78 features were provided.")


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "Single traffic prediction",
        "Score one flow with the exact artefacts and preprocessing used in training: the 78 CICIDS2017 "
        "columns are reordered to the recorded feature order, passed through the committed ColumnTransformer "
        "(PowerTransformer → StandardScaler → passthrough), reduced to the 68 features the estimator was "
        "fitted on, and classified. Nothing is simulated.",
        kicker="Inference",
    )

    predictor = model_loader.require_model()

    with st.container(border=True):
        ui.section("Start from a real flow", "20 labelled rows from the training capture")
        cols = st.columns([1, 1, 1, 1.2])
        if cols[0].button("Load benign sample", width="stretch"):
            _set_values(data_service.sample_values_for(predictor, "BENIGN"))
            st.rerun()
        if cols[1].button("Load DDoS sample", width="stretch"):
            _set_values(data_service.sample_values_for(predictor, "DDoS"))
            st.rerun()
        if cols[2].button("Reset to zero", width="stretch"):
            _clear_values(predictor.feature_order)
            st.rerun()
        with cols[3]:
            pasted = st.text_input(
                "…or paste a flow as JSON",
                placeholder='{"Flow Duration": 120, "Destination Port": 80}',
                label_visibility="visible",
            )
            if pasted.strip():
                try:
                    payload = json.loads(pasted)
                    if not isinstance(payload, dict):
                        raise ValueError("expected a JSON object of feature → value")
                    unknown = [key for key in payload if key not in predictor.feature_order]
                    clean = {}
                    for key, value in payload.items():
                        if key in predictor.feature_order:
                            clean[key] = float(value)
                    _set_values(clean)
                    st.success(f"Applied {len(clean)} feature(s)." + (f" Ignored unknown: {', '.join(unknown[:5])}" if unknown else ""))
                except (ValueError, TypeError) as exc:
                    st.error(f"That JSON could not be used: {exc}")

    with st.form("single-prediction", clear_on_submit=False):
        ui.section("Flow features", "CICIDS2017 schema")
        _render_inputs(predictor)
        submitted = st.form_submit_button("Classify flow", type="primary", width="stretch")

    if submitted:
        values = _collect(predictor)
        invalid = [name for name, value in values.items() if value is None or pd.isna(value)]
        try:
            with st.spinner("Scoring…"):
                result = prediction_service.predict_single(predictor, values)
        except Exception as exc:  # noqa: BLE001 - surfaced to the operator, never swallowed
            st.error(f"Scoring failed: {type(exc).__name__}: {exc}")
            st.stop()
        if invalid:
            st.warning(f"{len(invalid)} value(s) were not numeric and were treated as 0.0: {', '.join(invalid[:8])}")
        _result_card(result, predictor)

        with st.expander("How this prediction was produced"):
            st.markdown(
                f"""
1. **Schema** — the {len(predictor.feature_order)} form values are placed in the recorded
   `feature_order`; any field left blank is passed as `NaN`.
2. **Sanitise** — `Predictor._sanitise` coerces to numeric, maps `±inf → NaN` and fills with `0.0`
   (CICIDS rate columns are infinite when `Flow Duration == 0`).
3. **Transform** — `models/preprocessor.joblib` `ColumnTransformer`: PowerTransformer on 39 columns,
   StandardScaler on 21, passthrough on 18.
4. **Select** — the {len(predictor.model_features or [])} columns the estimator was fitted on.
5. **Predict** — `{ui.estimator_name(predictor.estimator)}` from `models/best_model.joblib`, classes `{', '.join(predictor.classes)}`.
                """
            )

    ui.footer(
        [
            f"Artefact version {predictor.version} · loaded {predictor.loaded_at}",
            "Unset features are scored as 0.0 by design; for real traffic supply the full 78-column vector "
            "(see the Batch detection page for CSV upload).",
        ]
    )
