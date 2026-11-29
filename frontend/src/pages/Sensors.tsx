import { ErrorBox, KeyValue, Loading, Panel, Pill, StatCard } from "../components/ui";
import { api } from "../lib/api";
import { formatDateTime, formatNumber, relativeFrom } from "../lib/format";
import { usePolled } from "../lib/usePolled";

const tone = (status: string) => (status === "online" ? "ok" : status === "degraded" ? "warn" : status === "offline" ? "bad" : "neutral") as
  | "ok"
  | "warn"
  | "bad"
  | "neutral";

const SENSOR_COMMAND =
  "python scripts/zeek_forward.py --url <this-deployment-url> --log-dir /opt/zeek/logs/current --follow";

export function SensorsPage() {
  const { data, error, loading } = usePolled(() => api.sensors(), 5000, []);

  if (loading && !data) return <Loading label="Loading sensors" />;

  const diagnostics = data?.diagnostics;
  const authFailures = diagnostics?.auth_failures ?? [];
  const batches = diagnostics?.batches ?? [];

  return (
    <>
      <ErrorBox error={error} />
      {data && (
        <>
          <div className="stat-grid">
            <StatCard
              label="Sensors registered"
              value={formatNumber(data.summary.total)}
              accent={data.summary.total > 0 ? "cyan" : "amber"}
              foot="agents that sent a heartbeat or a batch"
            />
            <StatCard
              label="Connected"
              value={formatNumber(data.summary.connected)}
              accent={data.summary.connected > 0 ? "green" : "red"}
              foot={`heartbeat or event within ${data.stale_after_s}s`}
            />
            <StatCard
              label="Delivering events"
              value={formatNumber(data.summary.online)}
              accent={data.summary.online > 0 ? "green" : "amber"}
              foot="events arrived within the threshold"
            />
            <StatCard
              label="Heartbeat only"
              value={formatNumber(data.summary.degraded)}
              accent={data.summary.degraded > 0 ? "amber" : "cyan"}
              foot="agent alive, no traffic yet"
            />
            <StatCard
              label="Events stored"
              value={formatNumber(data.summary.events)}
              accent="violet"
              foot="zeek_events rows"
            />
            <StatCard
              label="Dead letters"
              value={formatNumber(data.summary.dead_letters)}
              accent={data.summary.dead_letters > 0 ? "red" : "cyan"}
              foot="records that failed validation"
            />
          </div>

          <Panel
            title="Registered sensors"
            hint="liveness is a timestamp comparison: events land, or the agent heartbeats, or it is silent"
          >
            {data.sensors.length === 0 ? (
              <div className="empty">
                <strong>No sensor has ever contacted this deployment</strong>
                <div>
                  Nothing is pushing Zeek logs yet. Run the sensor agent where Zeek runs, then keep it running:
                </div>
                <pre className="json">{SENSOR_COMMAND}</pre>
                <div className="muted tiny">
                  First verify the path with <span className="mono">--self-test</span>: it registers the sensor and
                  validates one real record without storing anything.
                </div>
              </div>
            ) : (
              <div className="card-grid">
                {data.sensors.map((sensor) => (
                  <article key={sensor.sensor_id} className="sensor-card">
                    <header>
                      <div>
                        <div className="mono sensor-name">{sensor.sensor_id}</div>
                        <div className="muted tiny">{sensor.status_reason}</div>
                      </div>
                      <Pill text={sensor.status} tone={tone(sensor.status)} pulse={sensor.status === "online"} />
                    </header>
                    <dl className="sensor-metrics">
                      <div>
                        <dt>Events</dt>
                        <dd>{formatNumber(sensor.events)}</dd>
                      </div>
                      <div>
                        <dt>Scored</dt>
                        <dd>{formatNumber(sensor.scored)}</dd>
                      </div>
                      <div>
                        <dt>Unclassified</dt>
                        <dd>{formatNumber(sensor.unclassified)}</dd>
                      </div>
                      <div>
                        <dt>Attacks</dt>
                        <dd className={sensor.attacks > 0 ? "pred-attack" : ""}>{formatNumber(sensor.attacks)}</dd>
                      </div>
                      <div>
                        <dt>Duplicates</dt>
                        <dd>{formatNumber(sensor.duplicates)}</dd>
                      </div>
                      <div>
                        <dt>Rejected</dt>
                        <dd className={sensor.rejected_sent > 0 ? "pred-attack" : ""}>{formatNumber(sensor.rejected_sent)}</dd>
                      </div>
                    </dl>
                    <KeyValue
                      rows={[
                        ["Heartbeat", sensor.last_heartbeat_at ? `${relativeFrom(sensor.last_heartbeat_at)} (${formatNumber(sensor.heartbeats)} total)` : "never"],
                        ["Last event received", sensor.last_ingested_at ? relativeFrom(sensor.last_ingested_at) : "never"],
                        ["Last Zeek timestamp", formatDateTime(sensor.last_seen_ts)],
                        ["Agent", sensor.agent_version ?? "unknown"],
                        ["Host", sensor.hostname ?? "unknown"],
                        ["Source address", sensor.last_seen_ip ?? "unknown"],
                        ["Agent state", sensor.agent_state ?? "—"],
                        ["Log paths", sensor.log_paths.length ? sensor.log_paths.join(", ") : "—"],
                        ["Last error", sensor.last_error ?? "none"],
                      ]}
                    />
                  </article>
                ))}
              </div>
            )}
          </Panel>

          <div className="grid-2">
            <Panel title="Ingestion diagnostics" hint="what the server last accepted or refused">
              <KeyValue
                rows={[
                  ["Sensor mode", data.expected.mode],
                  ["Expected sensor id", <span className="mono">{data.expected.sensor_id}</span>],
                  ["Heartbeats received", formatNumber(diagnostics?.registered.heartbeats ?? 0)],
                  ["Records accepted", formatNumber(diagnostics?.registered.events_sent ?? 0)],
                  ["Records rejected", formatNumber(diagnostics?.registered.rejected ?? 0)],
                  ["Zeek model", diagnostics?.model.loaded ? `loaded (threshold ${diagnostics.model.threshold ?? "n/a"})` : (diagnostics?.model.error ?? "not loaded")],
                  ["Stale threshold", `${data.stale_after_s} s`],
                ]}
              />
            </Panel>
            <Panel title="Authentication failures" hint="rejected API keys and expired sessions, this process lifetime">
              {authFailures.length === 0 ? (
                <div className="empty compact">
                  <span className="muted">No authentication failure recorded since start.</span>
                </div>
              ) : (
                <table className="data-table dense">
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Path</th>
                      <th>Client</th>
                      <th>Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {authFailures.map((failure, index) => (
                      <tr key={`${failure.at}-${index}`}>
                        <td className="mono tiny">{formatDateTime(failure.at)}</td>
                        <td className="mono tiny">{failure.path ?? "—"}</td>
                        <td className="mono tiny">{failure.client ?? "—"}</td>
                        <td className="tiny">{failure.outcome}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>
          </div>

          <Panel title="Recent ingest batches" hint="newest first; dry runs validate without storing">
            {batches.length === 0 ? (
              <div className="empty compact">
                <span className="muted">No batch has reached this deployment yet.</span>
              </div>
            ) : (
              <table className="data-table dense">
                <thead>
                  <tr>
                    <th>Received</th>
                    <th>Sensor</th>
                    <th className="num">Sent</th>
                    <th className="num">Inserted</th>
                    <th className="num">Dup</th>
                    <th className="num">Scored</th>
                    <th className="num">Unclassified</th>
                    <th className="num">Rejected</th>
                    <th className="num">ms</th>
                  </tr>
                </thead>
                <tbody>
                  {batches.map((batch) => (
                    <tr key={batch.id}>
                      <td className="mono tiny">
                        {formatDateTime(batch.created_at)}
                        {batch.dry_run ? " · dry run" : ""}
                      </td>
                      <td className="mono tiny">{batch.sensor_id}</td>
                      <td className="num mono">{formatNumber(batch.received)}</td>
                      <td className="num mono">{formatNumber(batch.inserted)}</td>
                      <td className="num mono">{formatNumber(batch.duplicate)}</td>
                      <td className="num mono">{formatNumber(batch.scored)}</td>
                      <td className="num mono">{formatNumber(batch.unclassified)}</td>
                      <td className={`num mono${batch.rejected > 0 ? " pred-attack" : ""}`}>{formatNumber(batch.rejected)}</td>
                      <td className="num mono">{batch.duration_ms.toFixed(1)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          <div className="grid-2">
            <Panel title="Expected configuration" hint="from this deployment's environment">
              <KeyValue
                rows={[
                  ["Sensor id", <span className="mono">{data.expected.sensor_id}</span>],
                  ["Mode", data.expected.mode],
                  ["Local ingestion", data.expected.local_ingestion_enabled ? "enabled" : "disabled (remote sensors push)"],
                  ["Zeek log dir", <span className="mono">{data.expected.log_dir}</span>],
                  ["Log types", <span className="mono">{data.expected.log_types.join(", ")}</span>],
                ]}
              />
            </Panel>
            <Panel title="Ingestion service" hint="tailer and reader state reported by the app">
              <pre className="json">{JSON.stringify(data.ingestion, null, 2)}</pre>
            </Panel>
          </div>

          <Panel title="Log types ingested" hint="zeek_events grouped by log type; only conn is scored by the Zeek model">
            <KeyValue
              rows={
                Object.keys(data.counters.by_log_type).length
                  ? Object.entries(data.counters.by_log_type).map(([type, count]) => [type, formatNumber(count)] as [string, string])
                  : [["—", "no events stored"]]
              }
            />
          </Panel>
        </>
      )}
    </>
  );
}
