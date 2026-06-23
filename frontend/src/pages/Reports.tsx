import { useEffect, useState } from "react";
import MetricCard from "../components/MetricCard";
import SeverityBadge from "../components/SeverityBadge";
import {
  generateReport,
  getReport,
  getReports,
  type ReportSummary,
  type ThreatReport,
} from "../api";

export default function Reports() {
  const [list, setList] = useState<ReportSummary[] | null>(null);
  const [active, setActive] = useState<ThreatReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);

  async function loadList() {
    setLoading(true);
    try {
      setList(await getReports());
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadList();
  }, []);

  async function openReport(filename: string) {
    setError(null);
    try {
      setActive(await getReport(filename));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function onGenerate() {
    setError(null);
    setGenerating(true);
    try {
      await generateReport(150);
      await loadList();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setGenerating(false);
    }
  }

  if (loading) return <div className="state">Loading reports…</div>;

  const reportList = list ?? [];

  return (
    <div className="page">
      <h1>Executive Reports</h1>
      <p className="muted">
        Plain-language threat summaries. Generation works without an OpenAI key
        (it falls back to deterministic, CVSS-derived summaries).
      </p>

      <button className="primary" onClick={onGenerate} disabled={generating}>
        {generating ? "Generating…" : "Generate report (top 150)"}
      </button>
      {error && <div className="state error">{error}</div>}

      <div className="panel-row" style={{ marginTop: "18px" }}>
        <section className="panel">
          <h2>Saved Reports</h2>
          {reportList.length === 0 ? (
            <p className="muted">No reports yet.</p>
          ) : (
            <ul className="ranked-list">
              {reportList.map((r) => (
                <li
                  key={r.filename}
                  className="clickable"
                  onClick={() => openReport(r.filename)}
                >
                  <span>
                    <span className="mono">{r.filename}</span>
                    <br />
                    <span className="muted footnote">{r.generated_at}</span>
                  </span>
                  <span className="count">{r.total_threats}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel">
          <h2>Report Detail</h2>
          {!active ? (
            <p className="muted">Select a report to view it.</p>
          ) : (
            <>
              <p>
                <strong>{active.title}</strong>
              </p>
              <p className="muted">{active.executive_summary}</p>
              <div className="metric-grid small">
                <MetricCard label="Critical" value={active.critical_count} tone="critical" />
                <MetricCard label="High" value={active.high_count} tone="high" />
                <MetricCard label="Medium" value={active.medium_count} tone="medium" />
                <MetricCard label="Low" value={active.low_count} tone="low" />
              </div>
              <h2 style={{ marginTop: "16px" }}>Recommendations</h2>
              <ul className="bullet-list">
                {active.recommendations.map((rec, i) => (
                  <li key={i}>{rec}</li>
                ))}
              </ul>
              <h2 style={{ marginTop: "16px" }}>
                Sample Translations{" "}
                <span className="count">{active.translations.length}</span>
              </h2>
              {active.translations.slice(0, 5).map((t) => (
                <div className="translation" key={t.record_id}>
                  <div className="result-item-head">
                    <span className="mono">{t.record_id}</span>
                    <SeverityBadge level={t.risk_level} />
                  </div>
                  <div className="muted snippet">{t.business_summary}</div>
                </div>
              ))}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
