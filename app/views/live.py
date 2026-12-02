"""Live monitoring: real packets, real flows, the existing CICIDS model.

The page never auto-starts capture and never invents a metric. It shows the
engine's own counters and the rows SQLite actually contains. Demo replay is
labelled everywhere it appears and is filtered separately from live capture.
"""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from app.components import charts, ui
from app.services import live_service

VIEW_SOURCES = {"live": "Live capture", "demo": "Demo replay (CICIDS2017 rows)", "pcap": "PCAP replay (file)"}


def _mode_label(status: dict[str, Any] | None) -> str:
    mode = str((status or {}).get("mode") or "stopped")
    return {
        "live": "capturing",
        "demo": "demo replay",
        "pcap": "pcap replay",
        "starting": "starting",
        "stopping": "stopping",
        "error": "error",
        "stopped": "stopped",
    }.get(mode, mode)


def _status_badge(status: dict[str, Any] | None) -> tuple[str, str]:
    mode = str((status or {}).get("mode") or "stopped")
    if mode == "pcap" and not (status or {}).get("capture_running"):
        return "pcap replay complete", "warn"
    if mode in {"live", "demo", "pcap"}:
        return "sensor online", "ok"
    if mode == "error":
        return "sensor error", "bad"
    if mode == "starting":
        return "starting", "warn"
    return "sensor offline", "muted"


def _control_error(backend: Any, status: dict[str, Any] | None, exc: Exception) -> None:
    st.error(f"{type(exc).__name__}: {exc}")
    platform = (status or {}).get("platform") or {}
    if platform.get("install"):
        with st.expander("Platform capture requirements", expanded=False):
            st.markdown("\n".join(f"- {line}" for line in platform.get("install", [])))
            for note in platform.get("notes", []):
                st.caption(note)


def _controls(backend: Any, status: dict[str, Any] | None, view_source: str) -> None:
    ui.section("Operator controls", "capture, filters and flow timeouts")
    interfaces = (status or {}).get("interfaces") or []
    names = [item.get("name") for item in interfaces if item.get("name")]
    current_interface = (status or {}).get("interface")
    if current_interface and current_interface not in names:
        names.insert(0, current_interface)
    with st.container(border=True):
        col_a, col_b, col_c = st.columns([1.2, 1.6, 0.8])
        with col_a:
            interface = st.selectbox(
                "Network interface",
                options=names or ["(no interfaces found)"],
                index=names.index(current_interface) if current_interface in names else 0,
                key="live_interface",
                help="Scapy/Npcap interface name. Use the sensor CLI to list interfaces when unsure.",
            )
        with col_b:
            bpf = st.text_input(
                "Capture filter (BPF)",
                value=(status or {}).get("bpf_filter") or "tcp or udp",
                key="live_bpf",
                help="Examples: ip, tcp or udp, tcp port 443, not port 22. An allow-list rejects shell metacharacters.",
            )
        with col_c:
            st.caption("Passive capture only. No firewall changes, no blocking.")

        settings = (status or {}).get("config") or {}
        col_d, col_e, col_f, col_g = st.columns(4)
        with col_d:
            idle = st.number_input(
                "Idle timeout (s)", min_value=2.0, max_value=3600.0,
                value=float(settings.get("idle_timeout_s", 30.0)), step=5.0, key="live_idle"
            )
        with col_e:
            absolute = st.number_input(
                "Max flow duration (s)", min_value=10.0, max_value=86400.0,
                value=float(settings.get("flow_timeout_s", 120.0)), step=10.0, key="live_flow_timeout"
            )
        with col_f:
            st.caption("Timeouts apply to new flows. Active/idle features use the 5 s activity timeout.")
        with col_g:
            st.caption("Queue and inference limits are in `LiveConfig` / `NDR_LIVE_*`.")

        b1, b2, b3, b4 = st.columns(4)
        if b1.button("Start capture", key="live_start", width="stretch"):
            try:
                backend.configure(idle_timeout_s=idle, flow_timeout_s=absolute)
                backend.start_capture(interface, bpf)
                st.session_state["live_pending_source"] = "live"
                st.success(f"Capture started on {interface}.")
                st.rerun()
            except Exception as exc:  # noqa: BLE001 - shown to the operator
                _control_error(backend, status, exc)
        if b2.button("Stop capture", key="live_stop", width="stretch"):
            try:
                backend.stop()
                st.success("Capture stopped; buffered flows were finalised.")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if b3.button("Restart capture", key="live_restart", width="stretch"):
            try:
                backend.configure(idle_timeout_s=idle, flow_timeout_s=absolute)
                backend.restart_capture(interface, bpf)
                st.session_state["live_pending_source"] = "live"
                st.success("Capture restarted.")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if b4.button("Clear displayed events", key="live_clear", width="stretch"):
            try:
                backend.clear_events(source=view_source)
                st.session_state.pop("live_last_alert_id", None)
                st.success(f"Cleared {view_source} events from the live database.")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)

    ui.section("Demonstration replay", "real CICIDS2017 rows, never presented as live traffic")
    with st.container(border=True):
        st.markdown(
            "Demo mode replays labelled rows from a real CICIDS2017 capture through the **same** "
            "inference, event and alert path. It needs no capture permission. Every row is stored "
            "with `source=demo` and the page filters live and demo events separately."
        )
        rate = st.slider("Replay rate (rows/s)", min_value=0.5, max_value=30.0, value=2.0, step=0.5, key="live_demo_rate")
        d1, d2, d3, d4, d5 = st.columns(5)
        if d1.button("Start demo", key="live_demo_start", width="stretch"):
            try:
                backend.start_demo(rate=rate, loop=True)
                st.session_state["live_pending_source"] = "demo"
                st.success("Demo replay started.")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if d2.button("Pause", key="live_demo_pause", width="stretch"):
            try:
                backend.demo_action("pause")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if d3.button("Resume", key="live_demo_resume", width="stretch"):
            try:
                backend.demo_action("resume")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if d4.button("Restart", key="live_demo_restart", width="stretch"):
            try:
                backend.demo_action("restart")
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)
        if d5.button("Stop demo", key="live_demo_stop", width="stretch"):
            try:
                backend.stop()
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                _control_error(backend, status, exc)


def _summary_kpis(status: dict[str, Any], summary: dict[str, Any]) -> None:
    counters = status.get("counters") or {}
    flows = status.get("flows") or {}
    rates = status.get("rates") or {}
    latency = status.get("latency") or {}
    queue = status.get("queue") or {}
    ui.section("System status", "measured by the capture engine")
    ui.kpi_grid(
        [
            ("Capture engine", _mode_label(status), "live packet path" if status.get("mode") == "live" else "replay or stopped", "ok" if status.get("mode") in {"live", "demo", "pcap"} else "warn"),
            ("Interface", status.get("interface") or "—", "selected capture source", "info"),
            ("Uptime", live_service.format_uptime(status.get("uptime_s")), "since session start", "info"),
            ("Packets captured", f"{counters.get('packets_captured', 0):,}", "parsed IP packets plus non-IP frames", "info"),
            ("Flows generated", f"{flows.get('created', 0):,}", f"{flows.get('active', 0):,} still active", "violet"),
            ("Flows classified", f"{counters.get('flows_scored', 0):,}", "scored by the existing model", "ok"),
            ("Processing rate", live_service.format_rate(rates.get("packets_per_second"), "count"), "packets per second (10 s window)", "info"),
            ("Prediction latency", live_service.format_ms(latency.get("mean_ms")), "model time per flow", "info"),
            ("Queue", f"{queue.get('depth', 0):,}/{queue.get('max', 0):,}", f"{live_service.format_pct(queue.get('utilization'))} used", "warn" if (queue.get("utilization") or 0) > 0.7 else "ok"),
            ("Last prediction", status.get("last_prediction_iso") or "—", "successful inference", "info"),
        ]
    )


def _traffic_kpis(status: dict[str, Any], summary: dict[str, Any]) -> None:
    counters = status.get("counters") or {}
    rates = status.get("rates") or {}
    flows = status.get("flows") or {}
    ui.section("Live traffic metrics", "from captured packets and completed flows")
    ui.kpi_grid(
        [
            ("Packets / second", live_service.format_rate(rates.get("packets_per_second"), "count"), "10 s arrival rate", "info"),
            ("Throughput", live_service.format_rate(rates.get("bytes_per_second"), "bytes"), "10 s byte rate", "info"),
            ("Active flows", f"{flows.get('active', 0):,}", "bounded flow table", "violet"),
            ("Completed flows", f"{counters.get('flows_completed', 0):,}", "classified events", "ok"),
            ("TCP flows", f"{summary.get('tcp', 0):,}", "completed, this source", "info"),
            ("UDP flows", f"{summary.get('udp', 0):,}", "completed, this source", "info"),
            ("Benign", f"{summary.get('benign', 0):,}", "model label BENIGN", "ok"),
            ("Malicious", f"{summary.get('attacks', 0):,}", "scored as DDoS", "attack"),
            ("Errors", f"{summary.get('errors', 0):,}", "feature or model failures", "bad" if summary.get("errors") else "ok"),
        ]
    )


def _charts_block(metrics: dict[str, Any], summary: dict[str, Any]) -> None:
    system = metrics.get("system") or []
    series = metrics.get("series") or []
    left, right = st.columns(2, gap="large")
    with left:
        ui.section("Packets per second", "persisted counter deltas")
        if system:
            x = [live_service.format_ts(point.get("ts")) for point in system]
            charts.render(
                charts.lines(x, {"packets/s": [point.get("packets_per_second") for point in system]}, {"packets/s": ui.CYAN}, height=260, ylabel="packets/s"),
                "Derived from consecutive SQLite metric snapshots; the first sample has no rate.",
            )
        else:
            st.info("No system metrics yet. Start capture or demo replay.")
    with right:
        ui.section("Network throughput", "bytes per second")
        if system:
            x = [live_service.format_ts(point.get("ts")) for point in system]
            charts.render(
                charts.lines(x, {"throughput": [point.get("bytes_per_second") for point in system]}, {"throughput": ui.VIOLET}, height=260, ylabel="bytes/s"),
                "Same snapshots as the packet rate.",
            )
        else:
            st.info("No throughput samples yet.")

    left, right = st.columns(2, gap="large")
    with left:
        ui.section("Benign vs malicious", "classified flows per bucket")
        if series:
            x = [live_service.format_ts(point.get("bucket")) for point in series]
            charts.render(
                charts.lines(
                    x,
                    {
                        "benign": [point.get("benign") for point in series],
                        "malicious": [point.get("attacks") for point in series],
                    },
                    {"benign": ui.BENIGN_COLOR, "malicious": ui.ATTACK_COLOR},
                    height=260,
                    ylabel="flows",
                ),
                "Counts come from live_predictions, grouped by the API bucket.",
            )
        else:
            st.info("No classified flows in this window.")
    with right:
        ui.section("Protocol distribution", "completed flows")
        protocols = summary.get("protocols") or []
        if protocols:
            labels = [str(item.get("name") or "unknown").upper() for item in protocols]
            values = [int(item.get("count") or 0) for item in protocols]
            colours = [ui.CYAN if label == "TCP" else ui.VIOLET if label == "UDP" else ui.SLATE for label in labels]
            charts.render(charts.donut(labels, values, colours, height=260), "Derived from live_flows.protocol.")
        else:
            st.info("No protocol counts yet.")

    left, right = st.columns(2, gap="large")
    with left:
        ui.section("Active network connections", "flow table occupancy")
        if system:
            x = [live_service.format_ts(point.get("ts")) for point in system]
            charts.render(
                charts.lines(x, {"active flows": [point.get("flows_active") for point in system]}, {"active flows": ui.CYAN}, height=240),
                "Active flows are in-memory and bounded; completed flows are persisted.",
            )
        else:
            st.info("No active-flow samples yet.")
    with right:
        ui.section("Attack detection timeline", "malicious classifications")
        if series:
            x = [live_service.format_ts(point.get("bucket")) for point in series]
            charts.render(
                charts.lines(x, {"attacks": [point.get("attacks") for point in series]}, {"attacks": ui.ATTACK_COLOR}, height=240),
                "Each point is a model classification; it is decision support, not proof of an attack.",
            )
        else:
            st.info("No attacks in this window.")


def _tables(backend: Any, view_source: str, sound_enabled: bool) -> None:
    ui.section("Live prediction table", "newest first")
    try:
        events = backend.events(limit=200, offset=0, source=view_source)["events"]
    except Exception as exc:  # noqa: BLE001
        st.error(f"Could not read events: {type(exc).__name__}: {exc}")
        events = []
    if events:
        st.dataframe(live_service.event_frame(events), width="stretch", hide_index=True, height=340)
    else:
        st.info("No new network events received. Start capture or demo replay to populate this table.")

    ui.section("Live attack monitor", "incidents and suspicious flows")
    try:
        summary = backend.summary(source=view_source)
        alerts = backend.alerts(limit=100, offset=0, source=view_source)["alerts"]
    except Exception as exc:  # noqa: BLE001
        st.error(f"Could not read alerts: {type(exc).__name__}: {exc}")
        summary, alerts = {}, []
    attack_cols = st.columns(5)
    total_flows = int(summary.get("total") or 0)
    attacks = int(summary.get("attacks") or 0)
    attack_cols[0].metric("Detected attacks", f"{attacks:,}")
    attack_cols[1].metric("Attack share", f"{(attacks / total_flows):.1%}" if total_flows else "—")
    attack_cols[2].metric("Incidents", f"{len(alerts):,}")
    attack_cols[3].metric(
        "Top source",
        (summary.get("top_src_attackers") or [{"name": "—"}])[0].get("name") or "—",
    )
    attack_cols[4].metric(
        "Top destination",
        (summary.get("top_destinations") or [{"name": "—"}])[0].get("name") or "—",
    )

    left, right = st.columns([1, 1.2], gap="large")
    with left:
        ui.section("Most active source IPs", "malicious flows")
        sources = summary.get("top_src_attackers") or []
        if sources:
            st.dataframe(
                pd.DataFrame(
                    [{"source ip": item.get("name") or "—", "attacks": item.get("count")} for item in sources]
                ),
                width="stretch",
                hide_index=True,
                height=220,
            )
        else:
            st.info("No malicious source IPs recorded for this source.")
    with right:
        ui.section("Destination distribution", "all completed flows")
        destinations = summary.get("top_destinations") or []
        if destinations:
            labels = [str(item.get("name") or "—") for item in destinations]
            values = [int(item.get("count") or 0) for item in destinations]
            charts.render(charts.bar(labels, values, ui.CYAN, horizontal=True, height=240), "From live_flows.dst_ip.")
        else:
            st.info("No destination counts yet.")

    ui.section("Incident history", "acknowledge and filter")
    severity = st.selectbox("Severity filter", ["all", "CRITICAL", "HIGH", "MEDIUM", "LOW"], key="live_alert_severity")
    acknowledged_filter = st.selectbox("Acknowledged", ["all", "no", "yes"], key="live_alert_ack_filter")
    params: dict[str, Any] = {"limit": 100, "offset": 0, "source": view_source}
    if severity != "all":
        params["severity"] = severity
    if acknowledged_filter != "all":
        params["acknowledged"] = acknowledged_filter == "yes"
    try:
        filtered = backend.alerts(**params)["alerts"]
    except Exception as exc:  # noqa: BLE001
        st.error(f"Could not filter incidents: {type(exc).__name__}: {exc}")
        filtered = []
    if filtered:
        st.dataframe(live_service.alert_frame(filtered), width="stretch", hide_index=True, height=260)
        unacked = [alert for alert in filtered if not alert.get("acknowledged")]
        if unacked:
            ids = [int(alert["id"]) for alert in unacked]
            selected = st.selectbox("Alert to acknowledge", ids, key="live_ack_id")
            if st.button("Acknowledge selected alert", key="live_ack_button"):
                try:
                    backend.acknowledge_alert(selected)
                    st.rerun()
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Acknowledge failed: {type(exc).__name__}: {exc}")
    else:
        st.info("No incidents for this source and filter.")

    suspicious = [event for event in events if event.get("is_attack")]
    ui.section("Recent suspicious flows", "model-classified")
    if suspicious:
        st.dataframe(live_service.event_frame(suspicious), width="stretch", hide_index=True, height=240)
    else:
        st.info("No malicious flows in the current view.")

    if alerts:
        newest = alerts[0]
        previous = st.session_state.get("live_last_alert_id")
        if sound_enabled and previous is not None and newest.get("id") != previous:
            st.audio(live_service.beep_wav(), format="audio/wav", autoplay=True)
        st.session_state["live_last_alert_id"] = newest.get("id")


@st.fragment(run_every=2.0)
def _live_panel(backend: Any, view_source: str, sound_enabled: bool) -> None:
    try:
        status = backend.status()
    except Exception as exc:  # noqa: BLE001
        st.error(f"Live sensor is unreachable: {type(exc).__name__}: {exc}")
        return
    try:
        summary = backend.summary(source=view_source)
        metrics = backend.metrics(source=view_source)
    except Exception as exc:  # noqa: BLE001
        summary, metrics = {}, {}
        st.warning(f"Metrics could not be loaded: {type(exc).__name__}: {exc}")

    if view_source == "demo":
        ui.banner(
            "DEMONSTRATION MODE",
            "Replaying real, labelled CICIDS2017 rows. These events are not from your network and are "
            "stored separately with source=demo. Live capture rows are never mixed into this view.",
            "warn",
        )
    elif view_source == "pcap":
        ui.banner(
            "PCAP REPLAY",
            "Reading a capture file through the same packet, flow, feature and model path. These events "
            "are not from your current network and are stored separately with source=pcap.",
            "warn",
        )
    if status.get("mode") == "error" or status.get("capture_error"):
        ui.banner(
            "CAPTURE ERROR",
            str(status.get("capture_error") or status.get("last_error") or "the capture engine stopped"),
            "bad",
        )
    if status.get("mode") == "stopped":
        st.caption("Sensor is stopped. Events below are the stored history for this source; new events appear after a start.")
    errors = status.get("errors") or []
    if errors:
        with st.expander(f"Recent engine errors ({len(errors)})", expanded=False):
            st.dataframe(pd.DataFrame(errors), width="stretch", hide_index=True)

    _summary_kpis(status, summary)
    _traffic_kpis(status, summary)
    _charts_block(metrics, summary)
    _tables(backend, view_source, sound_enabled)

    st.caption(
        f"Model: {((status.get('predictor') or {}).get('estimator') or '—')} · "
        f"version {((status.get('predictor') or {}).get('version') or '—')} · "
        f"classes {', '.join((status.get('predictor') or {}).get('classes') or []) or '—'}. "
        "The model was trained on CICIDS2017 Friday DDoS; it supports BENIGN and DDoS only."
    )


def render() -> None:
    ui.inject_theme()
    ui.hero(
        "Live monitoring",
        "Packet capture -> bidirectional flows -> the 78 CICIDS2017 features -> the existing trained "
        "model -> events, alerts and SQLite. Every number on this page comes from a captured or replayed "
        "event; an idle sensor shows zeros and an explicit message.",
        kicker="Network Security Operations Center · live sensor",
    )

    engine, engine_note = live_service.local_engine()
    env_url, env_key, env_insecure = live_service.remote_settings()

    with st.sidebar:
        st.divider()
        st.markdown("#### Live sensor")
        default_mode = "Remote sensor" if env_url else "Local sensor"
        mode = st.radio(
            "Data source",
            ["Local sensor", "Remote sensor", "Demo replay"],
            index=["Local sensor", "Remote sensor", "Demo replay"].index(default_mode),
            key="live_data_source",
            help="Local runs capture in this process; remote reads an authenticated sensor API; demo replays real CICIDS rows.",
        )
        if engine_note:
            st.caption(engine_note)
        if engine is None:
            st.markdown(ui.pill("live engine unavailable", "bad"), unsafe_allow_html=True)
        else:
            engine.ensure_predictor()
            model = engine.status().get("predictor") or {}
            st.markdown(
                ui.pill(
                    f"model · {model.get('estimator') or 'unavailable'}",
                    "ok" if model.get("loaded") else "bad",
                ),
                unsafe_allow_html=True,
            )
            st.caption(f"{model.get('features_in', 0)} inputs → {model.get('features_model', 0)} model features")

    backend: Any | None = None
    status: dict[str, Any] | None = None

    if mode == "Remote sensor":
        with st.expander("Sensor connection", expanded=not bool(env_url)):
            url = st.text_input("Sensor URL", value=env_url, placeholder="https://sensor.example.com", key="live_remote_url")
            key = st.text_input("Sensor API key", value=env_key, type="password", key="live_remote_key")
            allow_insecure = st.checkbox(
                "Allow plain HTTP (lab only; never for a public network)",
                value=env_insecure,
                key="live_remote_insecure",
            )
            st.caption(
                "The key is used server-side by Streamlit and is never placed in the browser bundle. "
                "Use HTTPS (a tunnel or reverse proxy with TLS) and keep the sensor API off the public internet."
            )
        client, error = live_service.make_remote_client(url, key, allow_insecure)
        if client is None:
            st.error(error or "Remote sensor is not configured.")
            st.info(
                "Start a sensor with `python scripts/live_sensor.py --interface <iface>` and point this page "
                "at its HTTPS URL. Demo replay works without a sensor."
            )
            return
        backend = live_service.RemoteBackend(client)
        try:
            status = backend.status()
        except Exception as exc:  # noqa: BLE001
            st.error(f"Remote sensor is unreachable: {type(exc).__name__}: {exc}")
            st.caption("Check the URL, the API key and the sensor's TLS endpoint.")
            return
    else:
        if engine is None:
            st.error(f"The local live engine could not start: {engine_note or 'unknown error'}")
            st.info(
                "Streamlit Community Cloud cannot capture packets. Use Remote sensor mode with a sensor "
                "you run locally, or use Demo replay to explore the UI."
            )
            return
        backend = live_service.LocalBackend(engine)
        status = backend.status()

    current_source = live_service.source_of(status)
    pending_source = st.session_state.pop("live_pending_source", None)
    if pending_source in VIEW_SOURCES:
        st.session_state["live_view_source_radio"] = pending_source
    st.session_state.setdefault("live_view_source", current_source)
    view_source = st.radio(
        "Event source",
        options=list(VIEW_SOURCES),
        format_func=lambda value: VIEW_SOURCES[value],
        index=list(VIEW_SOURCES).index(st.session_state["live_view_source"]),
        horizontal=True,
        key="live_view_source_radio",
    )
    st.session_state["live_view_source"] = view_source

    if mode == "Demo replay" and status.get("mode") != "demo":
        st.info(
            "Demo replay is not running. Use **Start demo** below; the page will switch to the demo view "
            "and label every row as demonstration traffic."
        )

    sound_enabled = st.checkbox("Sound notification for new incidents", value=False, key="live_sound")
    if status.get("mode") in {"live", "demo", "pcap"}:
        ui.pills(
            [
                (_status_badge(status)[0], _status_badge(status)[1]),
                (f"mode · {_mode_label(status)}", "info"),
                (f"source · {view_source}", "warn" if view_source == "demo" else "ok"),
            ]
        )
    else:
        ui.pills([(_status_badge(status)[0], _status_badge(status)[1]), ("source · " + view_source, "muted")])

    _controls(backend, status, view_source)
    _live_panel(backend, view_source, sound_enabled)

    ui.footer(
        [
            "Detection is passive. The model classifies flow features; it does not inspect payloads and does not prove an attack occurred.",
            "The committed model supports BENIGN and DDoS only. It is not a general-purpose attack classifier.",
            "Live capture requires Scapy plus Npcap (Windows) or CAP_NET_RAW (Linux). Streamlit Cloud cannot capture a visitor's network.",
        ]
    )
