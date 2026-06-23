import { useEffect, useState } from "react";
import SeverityBadge from "../components/SeverityBadge";
import {
  getAlerts,
  getCorrelationGroups,
  type Alert,
  type CorrelationGroup,
} from "../api";

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[] | null>(null);
  const [groups, setGroups] = useState<CorrelationGroup[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    Promise.all([getAlerts(), getCorrelationGroups()])
      .then(([a, g]) => {
        if (cancelled) return;
        setAlerts(a);
        setGroups(g);
      })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return <div className="state">Loading alerts…</div>;
  if (error) return <div className="state error">Failed to load: {error}</div>;

  const alertList = alerts ?? [];
  const groupList = groups ?? [];

  return (
    <div className="page">
      <h1>Alerts &amp; Correlation</h1>
      {alertList.length === 0 && groupList.length === 0 && (
        <p className="muted">
          No alerts yet. Run the batch job:{" "}
          <span className="mono">python -m scripts.generate_correlation</span>.
        </p>
      )}

      <section className="panel">
        <h2>
          Active Alerts <span className="count">{alertList.length}</span>
        </h2>
        {alertList.length === 0 ? (
          <p className="muted">No active alerts.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Severity</th>
                <th>Impact</th>
                <th>Blast radius</th>
                <th>Priority</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {alertList.map((a) => (
                <tr key={a.alert_id}>
                  <td>{a.title}</td>
                  <td>
                    <SeverityBadge level={a.severity} />
                  </td>
                  <td className="mono">{a.impact_score.toFixed(1)}</td>
                  <td>{a.blast_radius}</td>
                  <td className="mono">{a.recommended_priority}</td>
                  <td>{a.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel" style={{ marginTop: "18px" }}>
        <h2>
          Correlation Groups <span className="count">{groupList.length}</span>
        </h2>
        {groupList.length === 0 ? (
          <p className="muted">No correlation groups.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Group</th>
                <th>Size</th>
                <th>Corr.</th>
                <th>Primary technique</th>
                <th>Impact</th>
                <th>Level</th>
              </tr>
            </thead>
            <tbody>
              {groupList.map((g) => (
                <tr key={g.group_id}>
                  <td className="mono">{g.group_id}</td>
                  <td className="mono">{g.size}</td>
                  <td className="mono">{g.correlation_score.toFixed(2)}</td>
                  <td className="mono">{g.primary_technique}</td>
                  <td className="mono">{g.impact_score.toFixed(1)}</td>
                  <td>
                    <SeverityBadge level={g.impact_level} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
