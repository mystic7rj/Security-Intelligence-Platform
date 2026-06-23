interface MetricCardProps {
  label: string;
  value: number | string;
  tone?: "critical" | "high" | "medium" | "low" | "neutral";
}

export default function MetricCard({ label, value, tone = "neutral" }: MetricCardProps) {
  return (
    <div className={`metric-card tone-${tone}`}>
      <div className="metric-value">{value}</div>
      <div className="metric-label">{label}</div>
    </div>
  );
}
