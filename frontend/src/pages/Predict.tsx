import { useState } from "react";
import SeverityBadge from "../components/SeverityBadge";
import { predict, type PredictionResult } from "../api";

export default function Predict() {
  const [description, setDescription] = useState("");
  const [title, setTitle] = useState("");
  const [source, setSource] = useState("NVD");
  const [result, setResult] = useState<PredictionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setResult(null);
    setLoading(true);
    try {
      const res = await predict({ description, title, source });
      setResult(res);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const confidencePct = result ? Math.round(result.confidence_score * 100) : 0;

  return (
    <div className="page">
      <h1>Severity Prediction</h1>
      <p className="muted">
        Paste a CVE description and the ML model predicts its severity bucket
        from the text and structural signals (the CVSS score is never used as
        input).
      </p>

      <form className="predict-form" onSubmit={onSubmit}>
        <label>
          CVE Description
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="A remote attacker can execute arbitrary code via…"
            rows={6}
            required
          />
        </label>

        <div className="field-row">
          <label>
            Title (optional)
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="CVE-2024-12345"
            />
          </label>
          <label>
            Source
            <input value={source} onChange={(e) => setSource(e.target.value)} />
          </label>
        </div>

        <button type="submit" disabled={loading || !description.trim()}>
          {loading ? "Predicting…" : "Predict severity"}
        </button>
      </form>

      {error && <div className="state error">{error}</div>}

      {result && (
        <section className="panel result-panel">
          <h2>Prediction</h2>
          <div className="result-head">
            <SeverityBadge level={result.predicted_label} />
            <span className="muted">via {result.model_used}</span>
          </div>
          <div className="confidence">
            <div className="confidence-label">
              Confidence <span className="mono">{confidencePct}%</span>
            </div>
            <div className="confidence-bar">
              <div
                className="confidence-fill"
                style={{ width: `${confidencePct}%` }}
              />
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
