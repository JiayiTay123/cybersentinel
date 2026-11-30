import { useState, type FormEvent } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../api/client.ts'
import { SEVERITIES } from '../api/types.ts'
import FindingCard from '../components/FindingCard.tsx'
import {
  Card,
  Empty,
  ErrorMessage,
  Fields,
  Loading,
  Pagination,
  SeverityBadge,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { formatTime } from '../lib/format.ts'

const PAGE_SIZE = 25

export function AlertList() {
  const [params, setParams] = useSearchParams()
  const severity = params.get('severity') ?? ''
  const host = params.get('host') ?? ''
  const source = params.get('source') ?? ''
  const offset = Number(params.get('offset') ?? 0) || 0
  const [hostInput, setHostInput] = useState(host)
  const [sourceInput, setSourceInput] = useState(source)

  const { data, error, loading } = useApi(
    () => api.listAlerts({ limit: PAGE_SIZE, offset, severity, host, source }),
    [severity, host, source, offset],
  )

  function update(changes: Record<string, string>) {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setParams(next)
  }

  function applyText(event: FormEvent) {
    event.preventDefault()
    update({ host: hostInput.trim(), source: sourceInput.trim(), offset: '' })
  }

  return (
    <>
      <h1>Alerts</h1>
      <Card>
        <form className="filters" onSubmit={applyText}>
          <label>
            Severity
            <select
              value={severity}
              onChange={(e) => update({ severity: e.target.value, offset: '' })}
            >
              <option value="">All</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <label>
            Host
            <input value={hostInput} onChange={(e) => setHostInput(e.target.value)} />
          </label>
          <label>
            Source
            <input value={sourceInput} onChange={(e) => setSourceInput(e.target.value)} />
          </label>
          <button type="submit">Filter</button>
        </form>
        {error && <ErrorMessage error={error} />}
        {loading && !data && <Loading label="Loading alerts" />}
        {data && data.items.length === 0 && <Empty>No alerts match these filters.</Empty>}
        {data && data.items.length > 0 && (
          <>
            <table>
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Source</th>
                  <th>Host</th>
                  <th>User</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.id}>
                    <td className="nowrap">{formatTime(a.timestamp)}</td>
                    <td>
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td>
                      <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                    </td>
                    <td>{a.source}</td>
                    <td>{a.host ?? '-'}</td>
                    <td>{a.user ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination
              total={data.total}
              limit={PAGE_SIZE}
              offset={offset}
              onChange={(o) => update({ offset: o ? String(o) : '' })}
            />
          </>
        )}
      </Card>
    </>
  )
}

export function AlertDetailPage() {
  const { alertId = '' } = useParams()
  const { data: alert, error, loading } = useApi(() => api.getAlert(alertId), [alertId])

  if (error) return <ErrorMessage error={error} />
  if (loading || !alert) return <Loading label="Loading alert" />

  return (
    <>
      <p className="breadcrumb">
        <Link to="/alerts">Alerts</Link> /
      </p>
      <h1>{alert.title}</h1>
      <Card title="Alert details (as ingested)">
        <Fields
          rows={[
            ['Reported severity', <SeverityBadge key="severity" severity={alert.severity} />],
            ['Time', formatTime(alert.timestamp)],
            ['Source', alert.source],
            ['Source alert ID', alert.source_alert_id],
            ['Host', alert.host],
            ['User', alert.user],
            ['Process', alert.process_name],
            ['Parent process', alert.parent_process_name],
            ['Source IP', alert.source_ip],
            [
              'Destination',
              alert.destination_ip &&
                `${alert.destination_ip}${alert.destination_port !== null ? `:${alert.destination_port}` : ''}`,
            ],
            ['Domain', alert.domain],
            ['File hash', alert.file_hash && <code key="hash">{alert.file_hash}</code>],
            ['CyberSentinel ID', <code key="id">{alert.id}</code>],
            ['Ingested', formatTime(alert.ingested_at)],
          ]}
        />
        {alert.description && <p>{alert.description}</p>}
        {alert.command_line && (
          <>
            <h3>Command line</h3>
            <pre>{alert.command_line}</pre>
          </>
        )}
        {alert.ingestion_notes.length > 0 && (
          <>
            <h3>Ingestion notes</h3>
            <ul>
              {alert.ingestion_notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </>
        )}
      </Card>

      <Card title={`Indicators (${alert.indicators.length})`}>
        {alert.indicators.length === 0 ? (
          <Empty>No indicators were extracted from this alert.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Found in</th>
                <th>Defanged in source</th>
              </tr>
            </thead>
            <tbody>
              {alert.indicators.map((i) => (
                <tr key={i.indicator_id}>
                  <td>{i.type}</td>
                  <td>
                    <Link to={`/indicators/${i.indicator_id}`}>
                      <code>{i.value}</code>
                    </Link>
                  </td>
                  <td>{i.fields.join(', ')}</td>
                  <td>{i.defanged ? 'yes' : 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title={`Detection findings (${alert.detections.length})`}>
        {alert.detections.length === 0 ? (
          <Empty>
            No findings stored for this alert. Findings appear after an investigation containing
            it is analysed; no findings does not mean the activity is benign.
          </Empty>
        ) : (
          alert.detections.map((d) => <FindingCard key={d.id} finding={d} />)
        )}
      </Card>

      <Card title="Original event">
        <details>
          <summary>Show the original record exactly as received</summary>
          <pre>{JSON.stringify(alert.raw, null, 2)}</pre>
        </details>
        <p className="muted">
          Fingerprint (SHA-256): <code>{alert.fingerprint}</code>
        </p>
      </Card>
    </>
  )
}
