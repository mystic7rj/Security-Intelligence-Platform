// Typed client for the FastAPI backend. Shapes mirror api/schemas.py.

export interface ModelInfo {
  model_name: string;
  metrics: Record<string, unknown>;
}

export interface MitreCount {
  id: string;
  count: number;
}

export interface SourceCount {
  source: string;
  count: number;
}

export interface DashboardSummary {
  total_threats: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  active_alerts: number;
  top_mitre: MitreCount[];
  sources: SourceCount[];
  last_ingestion: string | null;
}

export interface SearchResult {
  record_id: string;
  source: string;
  title: string;
  severity_score: number | null;
  mitre_technique_ids: string[];
  snippet: string;
}

export interface Alert {
  alert_id: string;
  title: string;
  severity: string;
  impact_score: number;
  blast_radius: string;
  recommended_priority: number;
  created_at: string;
  status: string;
}

export interface CorrelationGroup {
  group_id: string;
  size: number;
  correlation_score: number;
  primary_technique: string;
  group_summary: string;
  impact_score: number;
  impact_level: string;
  blast_radius: string;
  recommended_priority: number;
  record_ids: string[];
}

export interface ReportSummary {
  filename: string;
  title: string;
  generated_at: string;
  total_threats: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
}

export interface TranslationResult {
  record_id: string;
  original_title: string;
  business_summary: string;
  risk_level: string;
  recommended_actions: string[];
  affected_systems: string[];
  timestamp: string;
}

export interface ThreatReport {
  title: string;
  generated_at: string;
  executive_summary: string;
  total_threats: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  translations: TranslationResult[];
  recommendations: string[];
}

export interface PredictRequest {
  description: string;
  title?: string;
  source?: string;
}

export interface PredictionResult {
  record_id: string;
  predicted_label: string;
  confidence_score: number;
  model_used: string;
  timestamp: string;
}

async function getJson<T>(url: string): Promise<T> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Request failed (${resp.status}): ${url}`);
  }
  return resp.json() as Promise<T>;
}

export function getDashboardSummary(): Promise<DashboardSummary> {
  return getJson<DashboardSummary>("/api/dashboard/summary");
}

export function getModelInfo(): Promise<ModelInfo> {
  return getJson<ModelInfo>("/api/model");
}

export async function predict(body: PredictRequest): Promise<PredictionResult> {
  const resp = await fetch("/api/predict", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    throw new Error(`Prediction failed (${resp.status})`);
  }
  return resp.json() as Promise<PredictionResult>;
}

export function search(q: string, k = 12): Promise<SearchResult[]> {
  return getJson<SearchResult[]>(
    `/api/search?q=${encodeURIComponent(q)}&k=${k}`
  );
}

export function getAlerts(): Promise<Alert[]> {
  return getJson<Alert[]>("/api/alerts");
}

export function getCorrelationGroups(): Promise<CorrelationGroup[]> {
  return getJson<CorrelationGroup[]>("/api/correlation/groups");
}

export function getReports(): Promise<ReportSummary[]> {
  return getJson<ReportSummary[]>("/api/reports");
}

export function getReport(filename: string): Promise<ThreatReport> {
  return getJson<ThreatReport>(`/api/reports/${encodeURIComponent(filename)}`);
}

export async function generateReport(limit = 150): Promise<unknown> {
  const resp = await fetch(`/api/reports/generate?limit=${limit}`, {
    method: "POST",
  });
  if (!resp.ok) {
    throw new Error(`Report generation failed (${resp.status})`);
  }
  return resp.json();
}

// Bucket a CVSS-style score the same way the backend does.
export function scoreToLevel(score: number | null): string {
  const v = Number(score || 0);
  if (v >= 9) return "critical";
  if (v >= 7) return "high";
  if (v >= 4) return "medium";
  return "low";
}
