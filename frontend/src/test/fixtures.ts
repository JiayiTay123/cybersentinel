// Synthetic API responses for component tests (shaped like the real API).
import type {
  AlertDetail,
  AlertSummary,
  DashboardStats,
  Detection,
  IndicatorDetail,
  InvestigationDetail,
} from '../api/types.ts'

export const ALERT: AlertSummary = {
  id: '11111111-1111-4111-8111-111111111111',
  source_alert_id: 'SYN-0303',
  timestamp: '2026-11-28T08:55:03Z',
  source: 'edr',
  severity: 'high',
  title: 'Downloaded file executed from user profile',
  host: 'ws-031.corp.example',
  user: 'CORP\\carol',
}

export const DETECTION: Detection = {
  id: '22222222-2222-4222-8222-222222222222',
  investigation_id: '33333333-3333-4333-8333-333333333333',
  alert_id: ALERT.id,
  rule_id: 'CS-WIN-005',
  outcome: 'triggered',
  severity: 'medium',
  confidence: 'high',
  confidence_reason: 'base low; raised to high by 2 corroborating observation(s)',
  explanation: 'Malware delivered by phishing usually starts from these locations.',
  evidence: [
    {
      kind: 'alert_field',
      condition: "Executable path is inside a user's Downloads or Temp folder",
      role: 'required',
      field: 'command_line',
      observed: '\\Users\\carol\\Downloads\\invoice-8812.exe',
      reference: `alert ${ALERT.id}`,
    },
  ],
  missing_information: ['Whether the user intended to run this file is not recorded.'],
  recommendations: ['Identify how the file arrived.'],
  attack_techniques: ['T1204.002'],
  evaluated_at: '2026-12-01T00:00:00Z',
}

export const ALERT_DETAIL: AlertDetail = {
  ...ALERT,
  description: 'invoice-8812.exe written to Downloads and executed.',
  process_name: 'invoice-8812.exe',
  parent_process_name: null,
  command_line: 'C:\\Users\\carol\\Downloads\\invoice-8812.exe /silent',
  source_ip: null,
  destination_ip: null,
  destination_port: null,
  domain: null,
  file_hash: 'md5=44d88612fea8a8f36de82e1278abb02f',
  tags: [],
  fingerprint: 'a'.repeat(64),
  ingested_at: '2026-12-01T00:00:00Z',
  ingestion_notes: [],
  raw: { alert_id: 'SYN-0303' },
  indicators: [
    {
      indicator_id: '44444444-4444-4444-8444-444444444444',
      type: 'md5',
      value: '44d88612fea8a8f36de82e1278abb02f',
      fields: ['file_hash'],
      defanged: false,
    },
  ],
  detections: [DETECTION],
}

export const STATS: DashboardStats = {
  total_alerts: 3,
  alerts_by_severity: { informational: 0, low: 0, medium: 2, high: 1, critical: 0 },
  alerts_by_source: { edr: 1, proxy: 1, 'email-gateway': 1 },
  total_indicators: 6,
  indicators_by_type: { domain: 2, ipv4: 2, md5: 1, sha256: 1 },
  total_investigations: 1,
  investigations_by_status: { analyzed: 1 },
  total_findings: 4,
  findings_by_severity: { informational: 0, low: 0, medium: 4, high: 0, critical: 0 },
  recent_alerts: [ALERT],
  recent_findings: [
    {
      id: DETECTION.id,
      rule_id: 'CS-WIN-005',
      title: "Executable run from a user's Downloads or Temp folder",
      severity: 'medium',
      confidence: 'high',
      investigation_id: DETECTION.investigation_id,
      alert_id: ALERT.id,
      alert_title: ALERT.title,
      host: ALERT.host,
      evaluated_at: '2026-12-01T00:00:00Z',
    },
  ],
}

export const INDICATOR_DETAIL: IndicatorDetail = {
  id: '44444444-4444-4444-8444-444444444444',
  type: 'md5',
  value: '44d88612fea8a8f36de82e1278abb02f',
  ip_scope: null,
  validation_status: 'valid',
  first_observed: '2026-11-28T08:55:03Z',
  last_observed: '2026-11-28T08:55:03Z',
  alert_count: 1,
  alerts: [ALERT],
  enrichment_history: [],
}

export const INVESTIGATION: InvestigationDetail = {
  id: DETECTION.investigation_id,
  title: 'Phishing on ws-031',
  status: 'analyzed',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  analyzed_at: '2026-12-01T00:00:01Z',
  alert_count: 1,
  alerts: [ALERT],
  findings: [DETECTION],
  analysis: {
    analyzed_at: '2026-12-01T00:00:01Z',
    providers: ['mock'],
    enrichment: [],
    correlation: {
      settings: { window: 'PT1H' },
      alerts_considered: 1,
      groups: [],
      unrelated_alert_ids: [ALERT.id],
      links: [],
    },
    attack_version: '20.1',
    attack_mappings: [
      {
        technique_id: 'T1204.002',
        technique_name: 'User Execution: Malicious File',
        tactics: [{ shortname: 'execution', name: 'Execution' }],
        description: 'An adversary may rely upon a user opening a malicious file.',
        reference: 'https://attack.mitre.org/techniques/T1204/002',
        attack_version: '20.1',
        rule_id: 'CS-WIN-005',
        result_id: DETECTION.id,
        alert_id: ALERT.id,
        confidence: 'medium',
        confidence_reason: 'lower of finding confidence (high) and mapping fit (medium)',
        rationale: 'Mapped only when threat intelligence reports the hash as malicious.',
        evidence: DETECTION.evidence,
      },
    ],
    timeline: [
      {
        alert_id: ALERT.id,
        timestamp: ALERT.timestamp,
        title: ALERT.title,
        source: 'edr',
        host: ALERT.host,
        user: ALERT.user,
        rule_ids: ['CS-WIN-005'],
      },
    ],
  },
  reports: [],
}
