interface SeverityBadgeProps {
  level: string;
}

export default function SeverityBadge({ level }: SeverityBadgeProps) {
  const normalized = (level || "low").toLowerCase();
  return <span className={`badge badge-${normalized}`}>{normalized}</span>;
}
