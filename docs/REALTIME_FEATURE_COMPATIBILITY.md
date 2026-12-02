# Real-time feature compatibility with the CICIDS2017 model

## The contract

The committed artefacts are:

* `models/best_model.joblib` — RandomForest (the selected model; Decision Tree and Logistic
  Regression are the comparison models);
* `models/preprocessor.joblib` — `ColumnTransformer` / 78 → 68 feature selection.

`src/serving/predictor.py` is the only inference implementation. It:

1. reindexes the input to the recorded 78 feature names in order;
2. coerces numeric values and fills missing values with `0.0` (`Predictor._sanitise`);
3. calls the fitted `preprocessor` (78 → 68);
4. calls `predict` and `predict_proba`;
5. returns `label`, `is_attack`, `confidence` and `proba_attack`.

The live path does **not** create a second predictor. `src/live/features.py` builds the 78-value
dictionary and `src/live/engine.py` passes a batch of those rows to
`Predictor.predict_frame()`. A single flow goes through `Predictor.predict()` as a fallback.

`tests/test_live_features.py::test_feature_order_matches_the_committed_preprocessor` fails if the
sensor order and the bundle ever diverge. `tests/test_committed_artifacts.py` remains the guard for
the 78 → 68 → BENIGN/DDoS contract.

## What the live sensor produces

Every completed TCP/UDP flow produces all **78** values. There are no blank columns and no
fabricated packet payloads. The status of each value is deliberately recorded in
`src/live/features.py::FEATURE_NOTES` and available from `compatibility_report()`:

| Status | Count | Meaning |
|---|---:|---|
| exact | 53 | Directly measured from captured packets. |
| derived | 12 | Arithmetic on measured values; the only policy change is `0.0` instead of `inf` for zero-duration rates. |
| exact-duplicate | 1 | `Fwd Header Length.1` is CICFlowMeter's duplicate of `Fwd Header Length`. |
| heuristic | 1 | `Destination Port` when capture begins mid-stream. |
| approximate | 11 | Bulk/subflow counters and `min_seg_size_forward`, where CICFlowMeter's internal state cannot be reproduced exactly. |

### Approximate or heuristic values

| Feature(s) | Why it is not exact | What the sensor does |
|---|---|---|
| `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate` | CICFlowMeter groups payload-bearing packets into bulk transfers using its own state machine and a 1 s threshold. | Groups forward payload-bearing packets with a configurable 1 s inter-packet threshold; averages bytes/packets per bulk and measures bulk rate over the first→last packet interval. |
| `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate` | Same, backward direction. | Same grouping, backward direction. |
| `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes` | CICFlowMeter can split a flow into subflows at an inactivity gap; the exact split point depends on its internal timeout. | Splits on a configurable 1 s gap and reports the mean per-subflow totals for the direction. |
| `min_seg_size_forward` | CICFlowMeter's "minimum segment size" is derived from TCP/IP header internals and can be interpreted differently. | Minimum observed forward TCP header length in bytes. |
| `Destination Port` | If the capture begins after the TCP handshake, the client/server direction is ambiguous. | Uses a SYN/SYN-ACK when present; otherwise the lower port is the service port. This is correct for normal client/server TCP/UDP and a heuristic for peer-to-peer traffic. |

### Derived values and the zero-duration policy

`Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s` and `Bwd Packets/s` are divisions by duration.
CICIDS contains `inf` where duration is zero; the training pipeline replaced those with medians.
The live sensor returns `0.0` instead, and `Predictor._sanitise` also replaces non-finite values
before the transformer. This is the same documented serving substitution used by the single-flow
page; it is not a silent model change.

### Flags and headers

* `CWE Flag Count` maps the TCP CWR bit (CICFlowMeter calls it CWE).
* `ECE Flag Count` maps ECE.
* `Fwd PSH Flags` / `Bwd PSH Flags` and `Fwd URG Flags` / `Bwd URG Flags` count packets with the
  bit set in each direction.
* Header lengths are counted as `IP header + TCP/UDP header` in bytes. Packet lengths use the IP
  total length (header + payload), not the Ethernet frame, matching CICFlowMeter.

### Fields the model does not receive

Source/destination IP and the 5-tuple are **metadata** on the event, not model features. The model
only receives the 78 numbers. This is why a demo row can be scored even though CICIDS CSV rows do
not carry IP addresses: `src/live/demo.py` stores `src_ip=None`, `src_port=0` and marks
`ip_available=false` rather than inventing addresses.

## Validation and failure behaviour

`validate_features()` rejects:

* missing feature names;
* unexpected extra names;
* non-numeric values;
* `NaN` or `±inf`.

The engine converts a validation failure into an event with `status="error"` and a readable
`error` string. It does not crash capture, and it does not store a fabricated prediction. The
dashboard shows the error status and the message.

## Model capability, stated precisely

The committed model's classes are **BENIGN** and **DDoS**. The Live page displays only those labels.
It does not invent Brute Force, Port Scan, Web Attack or other CICIDS categories. A DDoS score on a
normal office flow is a model decision, not proof of an attack; the alert message says so.

The model was trained on the CICIDS2017 Friday DDoS capture, which is close to separable. The
in-distribution test F1 is about 0.97; cross-dataset transfer is weak and a zero-day probe scores
0 recall. See the main README's limitations.

## Reproducing the audit

```bash
python -c "from src.live.features import compatibility_report; import json; print(json.dumps(compatibility_report(), indent=2))"
python -m pytest tests/test_live_features.py tests/test_feature_contract.py -q
```

The first command prints the status and note for all 78 features; the second asserts ordering,
formulas, validation and the real model call.

## Packet-level limitations that the feature table cannot fix

* **No IP reassembly.** IPv4 fragments and IPv6 fragments are parsed as separate packets. Features
  derived from a fragmented datagram therefore see fragments, not the original datagram.
* **No TCP stream reassembly.** The model consumes per-flow packet statistics, not application
  payload; retransmissions and out-of-order segments are counted as packets, as in CICFlowMeter.
* **No IPv6 extension-header walk for ports.** Transport headers are read when Scapy can expose
  them directly; routing/extension headers can make a flow look non-TCP/UDP and it is then counted
  but not scored.
* **Capture point matters.** Promiscuous or mirror-port visibility changes which packets are seen;
  a mid-stream capture has no handshake to establish the client/server direction.
