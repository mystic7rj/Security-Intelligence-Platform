import { useState } from "react";
import ScoreBadge from "../components/ScoreBadge";
import { search, type SearchResult } from "../api";

export default function Search() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResult[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      setResults(await search(query, 12));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <h1>Semantic Search</h1>
      <p className="muted">
        Vector search over the threat corpus (local sentence-transformer
        embeddings — no API key required).
      </p>

      <form className="search-form" onSubmit={onSubmit}>
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="e.g. ransomware targeting healthcare, SMB remote code execution…"
        />
        <button className="primary" type="submit" disabled={loading || !query.trim()}>
          {loading ? "Searching…" : "Search"}
        </button>
      </form>

      {error && <div className="state error">{error}</div>}

      {results &&
        (results.length === 0 ? (
          <p className="muted">No matches above the similarity threshold.</p>
        ) : (
          <div className="result-list">
            {results.map((r) => (
              <div className="result-item" key={r.record_id}>
                <div className="result-item-head">
                  <span className="mono">{r.record_id}</span>
                  <span className="tag">{r.source}</span>
                  <ScoreBadge score={r.severity_score} />
                </div>
                <div className="result-title">{r.title || "(untitled)"}</div>
                <div className="muted snippet">{r.snippet}</div>
                {r.mitre_technique_ids.length > 0 && (
                  <div className="mitre-row">
                    {r.mitre_technique_ids.map((m) => (
                      <span className="tag mono" key={m}>
                        {m}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        ))}
    </div>
  );
}
