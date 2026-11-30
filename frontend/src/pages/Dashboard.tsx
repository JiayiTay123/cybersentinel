import { Link } from 'react-router-dom'
import { api } from '../api/client.ts'
import { SEVERITIES, type Severity } from '../api/types.ts'
import {
  Card,
  ConfidenceBadge,
  Empty,
  ErrorMessage,
  Loading,
  SeverityBadge,
} from '../components/ui.tsx'
import { formatTime } from '../lib/format.ts'
import { useApi } from '../hooks/useApi.ts'

function StatTile({ label, value, to }: { label: string; value: number; to: string }) {
  return (
    <Link to={to} className="stat-tile">
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </Link>
  )
}

/**
 * Counts per severity as a bar list. Severity is an ordered magnitude, so the
 * bars use one validated light-to-dark ramp; the name and count are always
 * written next to each bar, so colour never carries meaning on its own.
 */
export function SeverityBars({ counts, label }: { counts: Record<Severity, number>; label: string }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] ?? 0))
  return (
    <ul className="bar-list" aria-label={label}>
      {SEVERITIES.map((severity) => {
        const count = counts[severity] ?? 0
        return (
          <li key={severity} title={`${severity}: ${count}`}>
            <span className="bar-name">{severity}</span>
            <span className="bar-track">
              <span
                className={`bar-fill ramp-${severity}`}
                style={{ width: count ? `${(count / max) * 100}%` : '0' }}
              />
            </span>
            <span className="bar-value">{count}</span>
          </li>
        )
      })}
    </ul>
  )
}

export default function Dashboard() {
  const { data, error, loading } = useApi(() => api.stats(), [])

  if (error) return <ErrorMessage error={error} />
  if (loading || !data) return <Loading label="Loading dashboard" />

  return (
    <>
      <h1>Dashboard</h1>
      <div className="kpi-row">
        <StatTile label="Alerts" value={data.total_alerts} to="/alerts" />
        <StatTile label="Indicators" value={data.total_indicators} to="/indicators" />
        <StatTile label="Investigations" value={data.total_investigations} to="/investigations" />
        <StatTile label="Detection findings" value={data.total_findings} to="/investigations" />
      </div>

      <div className="grid-2">
        <Card title="Alerts by reported severity">
          <SeverityBars counts={data.alerts_by_severity} label="Alerts by reported severity" />
        </Card>
        <Card title="Findings by rule severity">
          {data.total_findings ? (
            <SeverityBars counts={data.findings_by_severity} label="Findings by rule severity" />
          ) : (
            <Empty>No findings yet. Analyse an investigation to run the detection rules.</Empty>
          )}
        </Card>
      </div>

      <div className="grid-2">
        <Card title="Recent detection findings">
          {data.recent_findings.length === 0 ? (
            <Empty>No findings yet.</Empty>
          ) : (
            <ul className="list">
              {data.recent_findings.map((f) => (
                <li key={f.id}>
                  <div className="list-main">
                    <Link to={`/investigations/${f.investigation_id}`}>
                      {f.rule_id} {f.title}
                    </Link>
                    <span className="muted">
                      {f.alert_title}
                      {f.host ? ` on ${f.host}` : ''}
                    </span>
                  </div>
                  <div className="list-badges">
                    <SeverityBadge severity={f.severity} />
                    <ConfidenceBadge confidence={f.confidence} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Recent alerts">
          {data.recent_alerts.length === 0 ? (
            <Empty>
              No alerts stored. Import some with <code>cybersentinel import &lt;file&gt;</code>.
            </Empty>
          ) : (
            <ul className="list">
              {data.recent_alerts.map((a) => (
                <li key={a.id}>
                  <div className="list-main">
                    <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                    <span className="muted">
                      {formatTime(a.timestamp)} · {a.source}
                      {a.host ? ` · ${a.host}` : ''}
                    </span>
                  </div>
                  <SeverityBadge severity={a.severity} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  )
}
