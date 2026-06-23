// No-build React UI for the Security Intelligence Platform.
//
// React + htm are loaded as ES modules from a CDN so this runs with no bundler
// and no native toolchain — handy on machines where Vite's native binaries are
// blocked. The canonical, fuller frontend lives in ../../frontend (Vite + TS).
// Served same-origin by FastAPI, so /api calls need no CORS.

import React, { useState, useEffect } from "https://esm.sh/react@18.3.1";
import { createRoot } from "https://esm.sh/react-dom@18.3.1/client";
import htm from "https://esm.sh/htm@3.1.1";

const html = htm.bind(React.createElement);

// ---- API helpers ----------------------------------------------------------

async function getJson(url) {
  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`Request failed (${resp.status}): ${url}`);
  return resp.json();
}

async function postJson(url, body) {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!resp.ok) throw new Error(`Request failed (${resp.status})`);
  return resp.json();
}

// Bucket a CVSS-style score the same way the backend / CLI dashboard does.
function scoreToLevel(score) {
  const v = Number(score || 0);
  if (v >= 9) return "critical";
  if (v >= 7) return "high";
  if (v >= 4) return "medium";
  return "low";
}

function formatMetric(value) {
  return typeof value === "number" ? value.toFixed(3) : String(value);
}

// ---- Presentational --------------------------------------------------------

function MetricCard({ label, value, tone = "neutral" }) {
  return html`
    <div className=${`metric-card tone-${tone}`}>
      <div className="metric-value">${value}</div>
      <div className="metric-label">${label}</div>
    </div>
  `;
}

function SeverityBadge({ level }) {
  const normalized = (level || "low").toLowerCase();
  return html`<span className=${`badge badge-${normalized}`}>${normalized}</span>`;
}

function ScoreBadge({ score }) {
  if (score === null || score === undefined)
    return html`<span className="muted">—</span>`;
  return html`<${SeverityBadge} level=${scoreToLevel(score)} /> <span className="mono">${Number(score).toFixed(1)}</span>`;
}

// ---- Dashboard -------------------------------------------------------------

function Dashboard() {
  const [summary, setSummary] = useState(null);
  const [model, setModel] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    Promise.all([getJson("/api/dashboard/summary"), getJson("/api/model")])
      .then(([s, m]) => {
        if (cancelled) return;
        setSummary(s);
        setModel(m);
      })
      .catch((e) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return html`<div className="state">Loading dashboard…</div>`;
  if (error) return html`<div className="state error">Failed to load: ${error}</div>`;
  if (!summary) return html`<div className="state">No data.</div>`;

  const metrics = model ? Object.entries(model.metrics || {}) : [];

  return html`
    <div className="page">
      <h1>Threat Dashboard</h1>

      <section className="metric-grid">
        <${MetricCard} label="Total Threats" value=${summary.total_threats} />
        <${MetricCard} label="Critical" value=${summary.critical} tone="critical" />
        <${MetricCard} label="High" value=${summary.high} tone="high" />
        <${MetricCard} label="Medium" value=${summary.medium} tone="medium" />
        <${MetricCard} label="Low" value=${summary.low} tone="low" />
        <${MetricCard} label="Active Alerts" value=${summary.active_alerts} />
      </section>

      <div className="panel-row">
        <section className="panel">
          <h2>Top MITRE Techniques</h2>
          ${
            summary.top_mitre.length === 0
              ? html`<p className="muted">No MITRE techniques mapped yet.</p>`
              : html`<ul className="ranked-list">
                  ${summary.top_mitre.map(
                    (t) => html`
                      <li key=${t.id}>
                        <span className="mono">${t.id}</span>
                        <span className="count">${t.count}</span>
                      </li>
                    `
                  )}
                </ul>`
          }
          <h2 style=${{ marginTop: "20px" }}>Sources</h2>
          <ul className="ranked-list">
            ${(summary.sources || []).map(
              (s) => html`
                <li key=${s.source}>
                  <span>${s.source}</span>
                  <span className="count">${s.count}</span>
                </li>
              `
            )}
          </ul>
        </section>

        <section className="panel">
          <h2>Active Model</h2>
          <p>
            <span className="muted">Model: </span>
            <span className="mono">${(model && model.model_name) || "unavailable"}</span>
          </p>
          ${
            metrics.length > 0
              ? html`<ul className="kv-list">
                  ${metrics
                    .filter(([k]) => k !== "per_class_f1" && k !== "model_name")
                    .map(
                      ([k, v]) => html`
                        <li key=${k}>
                          <span className="muted">${k}</span>
                          <span className="mono">${formatMetric(v)}</span>
                        </li>
                      `
                    )}
                </ul>`
              : html`<p className="muted">No metrics reported.</p>`
          }
          <p className="footnote">Last ingestion: ${summary.last_ingestion || "—"}</p>
        </section>
      </div>
    </div>
  `;
}

// ---- Search ----------------------------------------------------------------

function Search() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      setResults(await getJson(`/api/search?q=${encodeURIComponent(query)}&k=12`));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return html`
    <div className="page">
      <h1>Semantic Search</h1>
      <p className="muted">
        Vector search over the threat corpus (local sentence-transformer
        embeddings — no API key required).
      </p>

      <form className="search-form" onSubmit=${onSubmit}>
        <input
          value=${query}
          onChange=${(e) => setQuery(e.target.value)}
          placeholder="e.g. ransomware targeting healthcare, SMB remote code execution…"
        />
        <button className="primary" type="submit" disabled=${loading || !query.trim()}>
          ${loading ? "Searching…" : "Search"}
        </button>
      </form>

      ${error && html`<div className="state error">${error}</div>`}
      ${
        results &&
        (results.length === 0
          ? html`<p className="muted">No matches above the similarity threshold.</p>`
          : html`<div className="result-list">
              ${results.map(
                (r) => html`
                  <div className="result-item" key=${r.record_id}>
                    <div className="result-item-head">
                      <span className="mono">${r.record_id}</span>
                      <span className="tag">${r.source}</span>
                      <${ScoreBadge} score=${r.severity_score} />
                    </div>
                    <div className="result-title">${r.title || "(untitled)"}</div>
                    <div className="muted snippet">${r.snippet}</div>
                    ${
                      r.mitre_technique_ids.length > 0 &&
                      html`<div className="mitre-row">
                        ${r.mitre_technique_ids.map(
                          (m) => html`<span className="tag mono" key=${m}>${m}</span>`
                        )}
                      </div>`
                    }
                  </div>
                `
              )}
            </div>`)
      }
    </div>
  `;
}

// ---- Predict ---------------------------------------------------------------

function Predict() {
  const [description, setDescription] = useState("");
  const [title, setTitle] = useState("");
  const [source, setSource] = useState("NVD");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e) {
    e.preventDefault();
    setError(null);
    setResult(null);
    setLoading(true);
    try {
      setResult(await postJson("/api/predict", { description, title, source }));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const confidencePct = result ? Math.round(result.confidence_score * 100) : 0;

  return html`
    <div className="page">
      <h1>Severity Prediction</h1>
      <p className="muted">
        Paste a CVE description and the ML model predicts its severity bucket
        from the text and structural signals (the CVSS score is never used as
        input).
      </p>

      <form className="predict-form" onSubmit=${onSubmit}>
        <label>
          CVE Description
          <textarea
            value=${description}
            onChange=${(e) => setDescription(e.target.value)}
            placeholder="A remote attacker can execute arbitrary code via…"
            rows=${6}
            required
          ></textarea>
        </label>

        <div className="field-row">
          <label>
            Title (optional)
            <input
              value=${title}
              onChange=${(e) => setTitle(e.target.value)}
              placeholder="CVE-2024-12345"
            />
          </label>
          <label>
            Source
            <input value=${source} onChange=${(e) => setSource(e.target.value)} />
          </label>
        </div>

        <button className="primary" type="submit" disabled=${loading || !description.trim()}>
          ${loading ? "Predicting…" : "Predict severity"}
        </button>
      </form>

      ${error && html`<div className="state error">${error}</div>`}

      ${
        result &&
        html`
          <section className="panel result-panel">
            <h2>Prediction</h2>
            <div className="result-head">
              <${SeverityBadge} level=${result.predicted_label} />
              <span className="muted">via ${result.model_used}</span>
            </div>
            <div className="confidence">
              <div className="confidence-label">
                Confidence <span className="mono">${confidencePct}%</span>
              </div>
              <div className="confidence-bar">
                <div className="confidence-fill" style=${{ width: `${confidencePct}%` }}></div>
              </div>
            </div>
          </section>
        `
      }
    </div>
  `;
}

// ---- Alerts & Correlation --------------------------------------------------

function Alerts() {
  const [alerts, setAlerts] = useState(null);
  const [groups, setGroups] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    Promise.all([getJson("/api/alerts"), getJson("/api/correlation/groups")])
      .then(([a, g]) => {
        if (cancelled) return;
        setAlerts(a);
        setGroups(g);
      })
      .catch((e) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return html`<div className="state">Loading alerts…</div>`;
  if (error) return html`<div className="state error">Failed to load: ${error}</div>`;

  return html`
    <div className="page">
      <h1>Alerts & Correlation</h1>
      ${
        alerts.length === 0 && groups.length === 0
          ? html`<p className="muted">
              No alerts yet. Run the batch job:
              <span className="mono">python -m scripts.generate_correlation</span>.
            </p>`
          : null
      }

      <section className="panel">
        <h2>Active Alerts <span className="count">${alerts.length}</span></h2>
        ${
          alerts.length === 0
            ? html`<p className="muted">No active alerts.</p>`
            : html`<table className="data-table">
                <thead>
                  <tr>
                    <th>Alert</th><th>Severity</th><th>Impact</th>
                    <th>Blast radius</th><th>Priority</th><th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  ${alerts.map(
                    (a) => html`
                      <tr key=${a.alert_id}>
                        <td>${a.title}</td>
                        <td><${SeverityBadge} level=${a.severity} /></td>
                        <td className="mono">${Number(a.impact_score).toFixed(1)}</td>
                        <td>${a.blast_radius}</td>
                        <td className="mono">${a.recommended_priority}</td>
                        <td>${a.status}</td>
                      </tr>
                    `
                  )}
                </tbody>
              </table>`
        }
      </section>

      <section className="panel" style=${{ marginTop: "18px" }}>
        <h2>Correlation Groups <span className="count">${groups.length}</span></h2>
        ${
          groups.length === 0
            ? html`<p className="muted">No correlation groups.</p>`
            : html`<table className="data-table">
                <thead>
                  <tr>
                    <th>Group</th><th>Size</th><th>Corr.</th>
                    <th>Primary technique</th><th>Impact</th><th>Level</th>
                  </tr>
                </thead>
                <tbody>
                  ${groups.map(
                    (g) => html`
                      <tr key=${g.group_id}>
                        <td className="mono">${g.group_id}</td>
                        <td className="mono">${g.size}</td>
                        <td className="mono">${g.correlation_score.toFixed(2)}</td>
                        <td className="mono">${g.primary_technique}</td>
                        <td className="mono">${g.impact_score.toFixed(1)}</td>
                        <td><${SeverityBadge} level=${g.impact_level} /></td>
                      </tr>
                    `
                  )}
                </tbody>
              </table>`
        }
      </section>
    </div>
  `;
}

// ---- Reports ---------------------------------------------------------------

function Reports() {
  const [list, setList] = useState(null);
  const [active, setActive] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);

  async function loadList() {
    setLoading(true);
    try {
      setList(await getJson("/api/reports"));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadList();
  }, []);

  async function openReport(filename) {
    setError(null);
    try {
      setActive(await getJson(`/api/reports/${encodeURIComponent(filename)}`));
    } catch (err) {
      setError(err.message);
    }
  }

  async function generate() {
    setError(null);
    setGenerating(true);
    try {
      await postJson("/api/reports/generate?limit=150", null);
      await loadList();
    } catch (err) {
      setError(err.message);
    } finally {
      setGenerating(false);
    }
  }

  if (loading) return html`<div className="state">Loading reports…</div>`;

  return html`
    <div className="page">
      <h1>Executive Reports</h1>
      <p className="muted">
        Plain-language threat summaries. Generation works without an OpenAI key
        (it falls back to deterministic, CVSS-derived summaries).
      </p>

      <button className="primary" onClick=${generate} disabled=${generating}>
        ${generating ? "Generating…" : "Generate report (top 150)"}
      </button>
      ${error && html`<div className="state error">${error}</div>`}

      <div className="panel-row" style=${{ marginTop: "18px" }}>
        <section className="panel">
          <h2>Saved Reports</h2>
          ${
            !list || list.length === 0
              ? html`<p className="muted">No reports yet.</p>`
              : html`<ul className="ranked-list">
                  ${list.map(
                    (r) => html`
                      <li
                        key=${r.filename}
                        className="clickable"
                        onClick=${() => openReport(r.filename)}
                      >
                        <span>
                          <span className="mono">${r.filename}</span>
                          <br />
                          <span className="muted footnote">${r.generated_at}</span>
                        </span>
                        <span className="count">${r.total_threats}</span>
                      </li>
                    `
                  )}
                </ul>`
          }
        </section>

        <section className="panel">
          <h2>Report Detail</h2>
          ${
            !active
              ? html`<p className="muted">Select a report to view it.</p>`
              : html`
                  <p><strong>${active.title}</strong></p>
                  <p className="muted">${active.executive_summary}</p>
                  <div className="metric-grid small">
                    <${MetricCard} label="Critical" value=${active.critical_count} tone="critical" />
                    <${MetricCard} label="High" value=${active.high_count} tone="high" />
                    <${MetricCard} label="Medium" value=${active.medium_count} tone="medium" />
                    <${MetricCard} label="Low" value=${active.low_count} tone="low" />
                  </div>
                  <h2 style=${{ marginTop: "16px" }}>Recommendations</h2>
                  <ul className="bullet-list">
                    ${(active.recommendations || []).map(
                      (rec, i) => html`<li key=${i}>${rec}</li>`
                    )}
                  </ul>
                  <h2 style=${{ marginTop: "16px" }}>
                    Sample Translations
                    <span className="count">${(active.translations || []).length}</span>
                  </h2>
                  ${(active.translations || []).slice(0, 5).map(
                    (t) => html`
                      <div className="translation" key=${t.record_id}>
                        <div className="result-item-head">
                          <span className="mono">${t.record_id}</span>
                          <${SeverityBadge} level=${t.risk_level} />
                        </div>
                        <div className="muted snippet">${t.business_summary}</div>
                      </div>
                    `
                  )}
                `
          }
        </section>
      </div>
    </div>
  `;
}

// ---- Shell -----------------------------------------------------------------

const TABS = [
  ["dashboard", "Dashboard", Dashboard],
  ["search", "Search", Search],
  ["predict", "Severity Prediction", Predict],
  ["alerts", "Alerts", Alerts],
  ["reports", "Reports", Reports],
];

function App() {
  const [tab, setTab] = useState("dashboard");
  const Active = (TABS.find(([id]) => id === tab) || TABS[0])[2];
  return html`
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">◆</span>
          <span>Security Intelligence Platform</span>
        </div>
        <nav className="nav">
          ${TABS.map(
            ([id, label]) => html`
              <button
                key=${id}
                className=${tab === id ? "active" : ""}
                onClick=${() => setTab(id)}
              >
                ${label}
              </button>
            `
          )}
        </nav>
      </header>
      <main className="content">
        <${Active} />
      </main>
    </div>
  `;
}

createRoot(document.getElementById("root")).render(html`<${App} />`);
