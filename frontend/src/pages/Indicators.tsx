import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../api/client.ts'
import type { EnrichmentResult } from '../api/types.ts'
import {
  Badge,
  Card,
  Empty,
  ErrorMessage,
  Fields,
  Loading,
  Pagination,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { formatTime } from '../lib/format.ts'

const PAGE_SIZE = 25
const TYPES = ['ipv4', 'domain', 'md5', 'sha1', 'sha256']

export function IndicatorList() {
  const [params, setParams] = useSearchParams()
  const type = params.get('type') ?? ''
  const offset = Number(params.get('offset') ?? 0) || 0
  const { data, error, loading } = useApi(
    () => api.listIndicators({ limit: PAGE_SIZE, offset, type }),
    [type, offset],
  )

  function update(changes: Record<string, string>) {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setParams(next)
  }

  return (
    <>
      <h1>Indicators</h1>
      <Card>
        <div className="filters">
          <label>
            Type
            <select value={type} onChange={(e) => update({ type: e.target.value, offset: '' })}>
              <option value="">All</option>
              {TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
        </div>
        {error && <ErrorMessage error={error} />}
        {loading && !data && <Loading label="Loading indicators" />}
        {data && data.items.length === 0 && <Empty>No indicators found.</Empty>}
        {data && data.items.length > 0 && (
          <>
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Scope</th>
                  <th>Alerts</th>
                  <th>First seen</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((i) => (
                  <tr key={i.id}>
                    <td>{i.type}</td>
                    <td>
                      <Link to={`/indicators/${i.id}`}>
                        <code>{i.value}</code>
                      </Link>
                    </td>
                    <td>{i.ip_scope ?? '-'}</td>
                    <td>{i.alert_count}</td>
                    <td className="nowrap">{formatTime(i.first_observed)}</td>
                    <td className="nowrap">{formatTime(i.last_observed)}</td>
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

export function EnrichmentTable({ results }: { results: EnrichmentResult[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Provider</th>
          <th>Status</th>
          <th>Assessment</th>
          <th>What the provider reported</th>
          <th>Looked up</th>
        </tr>
      </thead>
      <tbody>
        {results.map((r, index) => (
          <tr key={`${r.provider}-${r.looked_up_at}-${index}`}>
            <td>
              {r.provider}
              {r.provider === 'mock' && <div className="muted">synthetic data</div>}
            </td>
            <td>{r.status}</td>
            <td>
              <Badge value={r.assessment} />
            </td>
            <td>
              {r.summary}
              {r.from_cache && <span className="muted"> (cached)</span>}
            </td>
            <td className="nowrap">{formatTime(r.looked_up_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function IndicatorDetailPage() {
  const { indicatorId = '' } = useParams()
  const { data, error, loading, reload } = useApi(
    () => api.getIndicator(indicatorId),
    [indicatorId],
  )
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<Error>()
  const [latest, setLatest] = useState<EnrichmentResult[]>()

  async function enrich(force: boolean) {
    setBusy(true)
    setActionError(undefined)
    try {
      setLatest(await api.enrichIndicator(indicatorId, force))
      reload()
    } catch (err) {
      setActionError(err instanceof Error ? err : new Error(String(err)))
    } finally {
      setBusy(false)
    }
  }

  if (error) return <ErrorMessage error={error} />
  if (loading && !data) return <Loading label="Loading indicator" />
  if (!data) return null

  return (
    <>
      <p className="breadcrumb">
        <Link to="/indicators">Indicators</Link> /
      </p>
      <h1>
        <code>{data.value}</code>
      </h1>
      <Card title="Indicator">
        <Fields
          rows={[
            ['Type', data.type],
            ['IP scope', data.ip_scope],
            ['Validation', data.validation_status],
            ['First observed', formatTime(data.first_observed)],
            ['Last observed', formatTime(data.last_observed)],
            ['Seen in alerts', String(data.alert_count)],
          ]}
        />
      </Card>

      <Card
        title="Threat intelligence"
        actions={
          <>
            <button className="primary" disabled={busy} onClick={() => void enrich(false)}>
              {busy ? 'Looking up…' : 'Enrich'}
            </button>
            <button disabled={busy} onClick={() => void enrich(true)}>
              Force fresh lookup
            </button>
          </>
        }
      >
        <p className="muted">
          A provider&apos;s reputation is evidence about the indicator&apos;s history, not proof.
          &quot;Unknown&quot; never means benign. Results under 24 hours old are reused unless a
          fresh lookup is forced.
        </p>
        {actionError && <ErrorMessage error={actionError} />}
        {latest && (
          <>
            <h3>Latest lookup</h3>
            <EnrichmentTable results={latest} />
          </>
        )}
        <h3>Lookup history</h3>
        {data.enrichment_history.length === 0 ? (
          <Empty>No lookups yet.</Empty>
        ) : (
          <EnrichmentTable results={data.enrichment_history} />
        )}
      </Card>

      <Card title="Alerts containing this indicator">
        <ul className="list">
          {data.alerts.map((a) => (
            <li key={a.id}>
              <div className="list-main">
                <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                <span className="muted">
                  {formatTime(a.timestamp)} · {a.source}
                </span>
              </div>
            </li>
          ))}
        </ul>
      </Card>
    </>
  )
}
