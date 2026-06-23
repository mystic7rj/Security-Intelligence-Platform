import { scoreToLevel } from "../api";
import SeverityBadge from "./SeverityBadge";

interface ScoreBadgeProps {
  score: number | null;
}

export default function ScoreBadge({ score }: ScoreBadgeProps) {
  if (score === null || score === undefined) {
    return <span className="muted">—</span>;
  }
  return (
    <>
      <SeverityBadge level={scoreToLevel(score)} />{" "}
      <span className="mono">{Number(score).toFixed(1)}</span>
    </>
  );
}
