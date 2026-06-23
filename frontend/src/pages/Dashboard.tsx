import { useEffect, useState } from "react";
import MetricCard from "../components/MetricCard";
import {
  getDashboardSummary,
  getModelInfo,
  type DashboardSummary,
  type ModelInfo,
} from "../api";

export default function Dashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [model, setModel] = useState<ModelInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    Promise.all([getDashboardSummary(), getModelInfo()])
      .then(([s, m]) => {
        if (cancelled) return;
        setSummary(s);
        setModel(m);
      })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return <div className="state">Loading dashboard…</div>;
  if (error) return <div className="state error">Failed to load: {error}</div>;
  if (!summary) return <div className="state">No data.</div>;

  return (
    <div className="page">
      <h1>Threat Dashboard</h1>

      <section className="metric-grid">
        <MetricCard label="Total Threats" value={summary.total_threats} />
        <MetricCard label="Critical" value={summary.critical} tone="critical" />
        <MetricCard label="High" value={summary.high} tone="high" />
        <MetricCard label="Medium" value={summary.medium} tone="medium" />
        <MetricCard label="Low" value={summary.low} tone="low" />
        <MetricCard label="Active Alerts" value={summary.active_alerts} />
      </section>

      <div className="panel-row">
        <section className="panel">
          <h2>Top MITRE Techniques</h2>
          {summary.top_mitre.length === 0 ? (
            <p className="muted">No MITRE techniques mapped yet.</p>
          ) : (
            <ul className="ranked-list">
              {summary.top_mitre.map((t) => (
                <li key={t.id}>
                  <span className="mono">{t.id}</span>
                  <span className="count">{t.count}</span>
                </li>
              ))}
            </ul>
          )}
          <h2 style={{ marginTop: "20px" }}>Sources</h2>
          <ul className="ranked-list">
            {summary.sources.map((s) => (
              <li key={s.source}>
                <span>{s.source}</span>
                <span className="count">{s.count}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel">
          <h2>Active Model</h2>
          <p>
            <span className="muted">Model: </span>
            <span className="mono">{model?.model_name ?? "unavailable"}</span>
          </p>
          {model && Object.keys(model.metrics).length > 0 ? (
            <ul className="kv-list">
              {Object.entries(model.metrics)
                .filter(([k]) => k !== "per_class_f1" && k !== "model_name")
                .map(([k, v]) => (
                  <li key={k}>
                    <span className="muted">{k}</span>
                    <span className="mono">{formatMetric(v)}</span>
                  </li>
                ))}
            </ul>
          ) : (
            <p className="muted">No metrics reported.</p>
          )}
          <p className="footnote">
            Last ingestion: {summary.last_ingestion ?? "—"}
          </p>
        </section>
      </div>
    </div>
  );
}

function formatMetric(value: unknown): string {
  if (typeof value === "number") return value.toFixed(3);
  return String(value);
}
