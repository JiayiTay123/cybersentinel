// Types mirroring the CyberSentinel REST API response schemas
// (src/cybersentinel/api/schemas.py). Timestamps are ISO 8601 UTC strings.

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'
export type Confidence = 'low' | 'medium' | 'high'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational']

export interface Page<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface FieldError {
  field: string
  message: string
}

export interface AlertSummary {
  id: string
  source_alert_id: string | null
  timestamp: string
  source: string
  severity: Severity
  title: string
  host: string | null
  user: string | null
}

export interface AlertIndicator {
  indicator_id: string
  type: string
  value: string
  fields: string[]
  defanged: boolean
}

export interface Evidence {
  kind: 'alert_field' | 'threat_intel'
  condition: string
  role: 'required' | 'corroborating'
  field: string | null
  observed: string
  reference: string
}

export interface Detection {
  id: string
  investigation_id: string
  alert_id: string
  rule_id: string
  outcome: string
  severity: Severity
  confidence: Confidence
  confidence_reason: string
  explanation: string
  evidence: Evidence[]
  missing_information: string[]
  recommendations: string[]
  attack_techniques: string[]
  evaluated_at: string
}

export interface AlertDetail extends AlertSummary {
  description: string | null
  process_name: string | null
  parent_process_name: string | null
  command_line: string | null
  source_ip: string | null
  destination_ip: string | null
  destination_port: number | null
  domain: string | null
  file_hash: string | null
  tags: string[]
  fingerprint: string
  ingested_at: string
  ingestion_notes: string[]
  raw: Record<string, unknown>
  indicators: AlertIndicator[]
  detections: Detection[]
}

export interface IndicatorSummary {
  id: string
  type: string
  value: string
  ip_scope: string | null
  validation_status: string
  first_observed: string
  last_observed: string
  alert_count: number
}

export interface EnrichmentResult {
  indicator: { type: string; value: string; ip_scope: string | null }
  provider: string
  status: 'found' | 'not_found' | 'skipped' | 'unsupported' | 'rate_limited' | 'error'
  assessment: 'flagged' | 'not_flagged' | 'unknown'
  summary: string
  looked_up_at: string
  from_cache: boolean
  detections: number | null
  suspicious: number | null
  total_sources: number | null
  categories: string[]
  tags: string[]
  provider_last_analysis: string | null
  reference: string | null
  error: string | null
}

export interface IndicatorDetail extends IndicatorSummary {
  alerts: AlertSummary[]
  enrichment_history: EnrichmentResult[]
}

export interface InvestigationSummary {
  id: string
  title: string
  status: 'open' | 'analyzed' | string
  created_at: string
  updated_at: string
  analyzed_at: string | null
  alert_count: number
}

export interface LinkReason {
  kind: string
  strength: 'confirmed' | 'potential'
  value: string
  detail: string
}

export interface AlertLink {
  earlier: string
  later: string
  strength: 'confirmed' | 'potential'
  reasons: LinkReason[]
  time_gap_seconds: number
  notes: string[]
}

export interface CorrelationGroup {
  group_id: string
  strength: 'confirmed' | 'potential'
  summary: string
  alert_ids: string[]
  first_seen: string
  last_seen: string
  hosts: string[]
  users: string[]
  shared_indicators: string[]
  links: AlertLink[]
}

export interface CorrelationResult {
  settings: { window: string }
  alerts_considered: number
  groups: CorrelationGroup[]
  unrelated_alert_ids: string[]
  links: AlertLink[]
}

export interface TechniqueMapping {
  technique_id: string
  technique_name: string
  tactics: { shortname: string; name: string }[]
  description: string
  reference: string
  attack_version: string
  rule_id: string
  result_id: string
  alert_id: string
  confidence: Confidence
  confidence_reason: string
  rationale: string
  evidence: Evidence[]
}

export interface TimelineEntry {
  alert_id: string
  timestamp: string
  title: string
  source: string
  host: string | null
  user: string | null
  rule_ids: string[]
}

export interface AnalysisOverview {
  analyzed_at: string
  providers: string[]
  enrichment: EnrichmentResult[]
  correlation: CorrelationResult
  attack_version: string
  attack_mappings: TechniqueMapping[]
  timeline: TimelineEntry[]
}

export interface ReportMeta {
  id: string
  investigation_id: string
  format: 'json' | 'markdown'
  generated_at: string
  sha256: string
  size_bytes: number
  content_url: string
}

export interface InvestigationDetail extends InvestigationSummary {
  alerts: AlertSummary[]
  findings: Detection[]
  analysis: AnalysisOverview | null
  reports: ReportMeta[]
}

export interface RecentFinding {
  id: string
  rule_id: string
  title: string
  severity: Severity
  confidence: Confidence
  investigation_id: string
  alert_id: string
  alert_title: string
  host: string | null
  evaluated_at: string
}

export interface DashboardStats {
  total_alerts: number
  alerts_by_severity: Record<Severity, number>
  alerts_by_source: Record<string, number>
  total_indicators: number
  indicators_by_type: Record<string, number>
  total_investigations: number
  investigations_by_status: Record<string, number>
  total_findings: number
  findings_by_severity: Record<Severity, number>
  recent_alerts: AlertSummary[]
  recent_findings: RecentFinding[]
}
