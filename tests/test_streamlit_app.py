"""Tests for the Streamlit console (app/) and the shared inference path it uses.

These run with the app dependencies only (pandas, scikit-learn, joblib, streamlit,
plotly). They never touch the network, DVC, MLflow or MongoDB: everything is read
from the committed artefacts in ``models/`` and ``reports/``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from app.services import config, data_service, drift_service, metrics_service, model_loader, prediction_service

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def predictor():
    from src.serving.predictor import load_predictor

    model, error = load_predictor()
    assert model is not None, f"committed artefacts must load, got: {error}"
    return model


# ---------------------------------------------------------------- artefacts


def test_committed_artefacts_exist():
    assert config.BEST_MODEL_PATH.is_file(), "models/best_model.joblib must be committed for Streamlit Cloud"
    assert config.PREPROCESSOR_PATH.is_file()
    assert config.BEST_MODEL_PATH.stat().st_size > 0


def test_predictor_exposes_the_training_contract(predictor):
    assert len(predictor.feature_order) == 78
    assert len(predictor.model_features or []) == 68
    assert predictor.classes == ["BENIGN", "DDoS"]
    assert predictor.estimator == "RandomForestClassifier"


def test_feature_order_matches_the_preprocessor_bundle(predictor):
    import joblib

    bundle = joblib.load(config.PREPROCESSOR_PATH)
    assert list(bundle["feature_order"]) == list(predictor.feature_order)
    # output_order is the ColumnTransformer's output order (power, scaler, remainder
    # blocks), a permutation of the inputs — not the input order itself.
    assert sorted(bundle["output_order"]) == sorted(bundle["feature_order"])
    assert set(bundle["model_features"]).issubset(set(bundle["output_order"]))


def test_estimator_was_fitted_on_the_recorded_feature_subset(predictor):
    import joblib

    bundle = joblib.load(config.PREPROCESSOR_PATH)
    model = joblib.load(config.BEST_MODEL_PATH)
    assert list(model.feature_names_in_) == list(bundle["model_features"])
    assert model.n_features_in_ == 68


def test_feature_groups_cover_every_model_feature(predictor):
    grouped = {name for members in prediction_service.FEATURE_GROUPS.values() for name in members}
    assert set(predictor.feature_order) <= grouped, sorted(set(predictor.feature_order) - grouped)


def test_serving_validation_report_is_green():
    report = metrics_service.serving_validation()
    assert report.get("ok") is True
    assert report.get("model_features_match") is True


# ---------------------------------------------------------------- predictions


def test_single_prediction_on_a_real_ddos_row(predictor):
    flow = json.loads((ROOT / "tests" / "fixtures" / "cicids" / "ddos_flow.json").read_text())
    result = prediction_service.predict_single(predictor, flow)
    assert result["label"] == "DDoS"
    assert result["is_attack"] is True
    assert result["confidence"] is not None and 0.5 <= result["confidence"] <= 1.0


def test_single_prediction_on_a_real_benign_row(predictor):
    flow = json.loads((ROOT / "tests" / "fixtures" / "cicids" / "benign_flow.json").read_text())
    result = prediction_service.predict_single(predictor, flow)
    assert result["label"] == "BENIGN"
    assert result["is_attack"] is False


def test_single_prediction_reports_blank_features(predictor):
    flow = json.loads((ROOT / "tests" / "fixtures" / "cicids" / "ddos_flow.json").read_text())
    partial = {k: flow[k] for k in list(flow)[:10]}
    result = prediction_service.predict_single(predictor, partial)
    assert result["provided_features"] == 10
    assert len(result["blank_features"]) == 68
    assert result["label"] in predictor.classes


def test_predict_frame_agrees_with_single_row_path(predictor):
    flow = json.loads((ROOT / "tests" / "fixtures" / "cicids" / "ddos_flow.json").read_text())
    frame = pd.DataFrame([flow])
    bulk = predictor.predict_frame(frame).iloc[0]
    single = predictor.predict(flow)
    assert bulk["label"] == single["label"]
    assert bulk["confidence"] == pytest.approx(single["confidence"])


def test_sample_flows_predict_with_high_accuracy(predictor):
    sample = data_service.sample_flows()
    assert len(sample) == 20, "the committed sample must keep 20 real labelled rows"
    truth = sample[config.TARGET_COLUMN].astype(str)
    results, report = prediction_service.predict_batch(predictor, sample)
    assert report.invalid_rows == 0
    assert len(results) == len(sample)
    accuracy = float((results["prediction"].astype(str) == truth.values).mean())
    assert accuracy >= 0.9, f"sample accuracy regressed to {accuracy:.3f}"


def test_empty_frame_scores_to_empty_frame(predictor):
    out = predictor.predict_frame(pd.DataFrame())
    assert out.empty
    assert list(out.columns) == ["label", "is_attack", "confidence", "proba_attack"]


# ---------------------------------------------------------------- batch uploads


def _sample_bytes() -> bytes:
    return config.SAMPLE_FLOWS_PATH.read_bytes()


def test_read_upload_accepts_the_sample_csv():
    frame = prediction_service.read_upload(_sample_bytes(), name="sample.csv")
    assert len(frame) == 20
    assert config.TARGET_COLUMN in frame.columns


def test_read_upload_rejects_non_csv_names():
    with pytest.raises(prediction_service.BatchValidationError, match="not a CSV"):
        prediction_service.read_upload(_sample_bytes(), name="flows.txt")


def test_read_upload_rejects_empty_payload():
    with pytest.raises(prediction_service.BatchValidationError, match="empty"):
        prediction_service.read_upload(b"", name="flows.csv")


def test_read_upload_rejects_headers_without_rows():
    with pytest.raises(prediction_service.BatchValidationError, match="no data rows"):
        prediction_service.read_upload(b"Destination Port,Flow Duration\n", name="flows.csv")


def test_read_upload_enforces_the_size_limit():
    payload = b"a" * (config.MAX_UPLOAD_BYTES + 1)
    with pytest.raises(prediction_service.BatchValidationError, match="limit is"):
        prediction_service.read_upload(payload, name="flows.csv")


def test_read_upload_enforces_the_row_limit():
    header = ",".join(["Destination Port", "Flow Duration"])
    rows = "\n".join(["80,1"] * (config.MAX_BATCH_ROWS + 1))
    payload = f"{header}\n{rows}\n".encode()
    with pytest.raises(prediction_service.BatchValidationError, match="rows; the limit"):
        prediction_service.read_upload(payload, name="flows.csv")


def test_batch_rejects_missing_feature_columns(predictor):
    frame = pd.DataFrame({"Destination Port": [80.0], "Flow Duration": [1.0]})
    with pytest.raises(prediction_service.BatchValidationError) as excinfo:
        prediction_service.predict_batch(predictor, frame)
    assert "76 of the 78" in str(excinfo.value)
    assert "Flow Bytes/s" in excinfo.value.missing_columns


def test_batch_excludes_non_numeric_rows(predictor):
    sample = data_service.sample_flows().head(4).copy()
    sample["Flow Duration"] = sample["Flow Duration"].astype(object)
    sample.loc[0, "Flow Duration"] = "n/a"
    results, report = prediction_service.predict_batch(predictor, sample)
    assert report.total_rows == 4
    assert report.invalid_rows == 1
    assert report.scored_rows == 3
    assert len(results) == 3
    rejected = prediction_service.rejections_frame(predictor, sample)
    assert len(rejected) == 1
    assert "Flow Duration" in rejected.iloc[0]["invalid_columns"]


def test_batch_reports_substituted_cells(predictor):
    sample = data_service.sample_flows().head(2).copy()
    sample.loc[0, "Flow Bytes/s"] = float("inf")
    sample.loc[1, "Flow Duration"] = None
    _, report = prediction_service.predict_batch(predictor, sample)
    assert report.infinite_cells >= 1
    assert report.missing_feature_cells >= 1
    assert report.substituted_cells == report.infinite_cells + report.missing_feature_cells


def test_batch_rejects_a_frame_with_no_scorable_rows(predictor):
    sample = data_service.sample_flows().head(2).copy()
    for column in predictor.feature_order:
        sample[column] = "junk"
    with pytest.raises(prediction_service.BatchValidationError, match="No row could be scored"):
        prediction_service.predict_batch(predictor, sample)


def test_batch_output_is_downloadable_csv(predictor):
    sample = data_service.sample_flows().head(5)
    results, _ = prediction_service.predict_batch(predictor, sample)
    payload = prediction_service.results_csv(results)
    reloaded = pd.read_csv(pd.io.common.BytesIO(payload))
    assert {"prediction", "confidence", "proba_attack"}.issubset(reloaded.columns)
    assert len(reloaded) == 5


def test_batch_counts_split_benign_and_attacks(predictor):
    sample = data_service.sample_flows()
    results, _ = prediction_service.predict_batch(predictor, sample)
    counts = prediction_service.summary_counts(results)
    assert counts["total"] == len(results)
    assert counts["benign"] + counts["attacks"] == counts["total"]


# ---------------------------------------------------------------- metrics


def test_training_results_name_the_best_model():
    results = metrics_service.training_results()
    assert results["best_model"] in {"Random Forest", "Decision Tree", "Logistic Regression"}
    assert len(results["validation_metrics"]) == 3


def test_algorithm_table_lists_the_three_candidates():
    table = metrics_service.algorithm_table()
    assert set(table["algorithm"]) == {"Random Forest", "Decision Tree", "Logistic Regression"}
    assert table["f1 (DDoS)"].between(0, 1).all()


def test_evaluation_report_has_test_metrics_and_matrix():
    metrics = metrics_service.test_metrics()
    assert 0.99 <= metrics["accuracy"] <= 1.0
    matrix = metrics_service.confusion_matrix()
    assert len(matrix) == 2 and all(len(row) == 2 for row in matrix)
    assert sum(sum(row) for row in matrix) == 44623


def test_classification_report_frame_is_built_from_json():
    frame = metrics_service.classification_report_frame()
    assert {"BENIGN", "DDoS"} <= set(frame["class"])
    assert {"macro avg", "weighted avg"} <= set(frame["class"]), "sklearn averages must be preserved"
    assert frame["precision"].between(0, 1).all()


def test_comparison_rows_are_labelled_from_metric_vectors():
    frame = metrics_service.model_comparison()
    assert not frame.empty
    assert set(frame["algorithm"]) <= {"Random Forest", "Decision Tree", "Logistic Regression", "registered run"}
    assert "Random Forest" in set(frame["algorithm"])


# ---------------------------------------------------------------- drift


def test_drift_report_is_parsed_from_the_evidently_payload():
    summary = drift_service.drift_summary()
    assert summary["available"], summary["reason"]
    assert summary["columns"] == 78
    assert summary["drifted_columns"] == 0
    assert "drift" in (summary["dataset_drift"] or "").lower()
    assert len(summary["table"]) == 78
    assert {"feature", "data_drift", "drift_score"} <= set(summary["table"].columns)


def test_drift_scores_are_ordered_and_bounded():
    table = drift_service.drift_summary()["table"]
    scores = table["drift_score"].astype(float).tolist()
    assert scores == sorted(scores, reverse=True)
    assert min(scores) >= 0


def test_full_drift_report_is_offered_for_download():
    payload = drift_service.report_download()
    assert payload is not None and len(payload) > 1_000_000


# ---------------------------------------------------------------- dataset facts


def test_dataset_totals_come_from_the_profile():
    totals = data_service.dataset_totals()
    assert totals["files"] == 8
    assert totals["rows"] == 2_830_743
    assert totals["labels"].get("BENIGN", 0) > 2_000_000


def test_training_capture_stats():
    stats = data_service.ddos_file_stats()
    assert stats["rows"] == 225_745
    assert stats["labels"] == {"BENIGN": 97718, "DDoS": 128027}


# ---------------------------------------------------------------- app startup


def test_app_starts_without_exceptions():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(ROOT / "app" / "streamlit_app.py"), default_timeout=180)
    app.run()
    assert not app.exception, [e.value for e in app.exception]
    assert len(app.markdown) > 5


@pytest.mark.parametrize(
    "module_name",
    ["overview", "performance", "comparison", "drift", "single", "batch", "mlops"],
)
def test_every_page_renders(module_name):
    from streamlit.testing.v1 import AppTest

    # from_string (not from_function) so the view keeps its module globals.
    app = AppTest.from_string(f"import app.views.{module_name} as view\nview.render()\n", default_timeout=180)
    app.run()
    assert not app.exception, [e.value for e in app.exception]


def test_single_flow_page_classifies_a_loaded_sample():
    """Click "Load DDoS sample", then "Classify flow": the page must return DDoS.

    This exercises the widget wiring (session-state keys, form submit) rather than
    the service layer, which is covered above.
    """

    from streamlit.testing.v1 import AppTest

    app = AppTest.from_string("import app.views.single as view\nview.render()\n", default_timeout=180)
    app.run()
    labels = [button.label for button in app.button]
    assert "Load DDoS sample" in labels and "Classify flow" in labels

    app.button[labels.index("Load DDoS sample")].click().run()
    loaded = {w.key: w.value for w in app.number_input if w.key == "feat::Destination Port"}
    assert loaded, "the sample must populate the form"

    app.button[[b.label for b in app.button].index("Classify flow")].click().run()
    assert not app.exception, [e.value for e in app.exception]
    verdicts = [block.value for block in app.markdown if "ndr-verdict" in block.value]
    assert any(">DDoS<" in value for value in verdicts), "expected the DDoS verdict card"
