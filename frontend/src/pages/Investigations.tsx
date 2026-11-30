import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api } from '../api/client.ts'
import type { AnalysisOverview, Detection, InvestigationDetail } from '../api/types.ts'
import FindingCard from '../components/FindingCard.tsx'
import {
  Badge,
  Card,
  ConfidenceBadge,
  Empty,
  ErrorMessage,
  Fields,
  Loading,
  Pagination,
  SafeExternalLink,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { formatTime, shortId } from '../lib/format.ts'
import { EnrichmentTable } from './Indicators.tsx'

const PAGE_SIZE = 25

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err))
}

// --- list ---------------------------------------------------------------------

export function InvestigationList() {
  const [offset, setOffset] = useState(0)
  const [title, setTitle] = useState('')
  const [createError, setCreateError] = useState<Error>()
  const navigate = useNavigate()
  const { data, error, loading } = useApi(
    () => api.listInvestigations({ limit: PAGE_SIZE, offset }),
    [offset],
  )

  async function create(event: FormEvent) {
    event.preventDefault()
    setCreateError(undefined)
    try {
      const created = await api.createInvestigation(title.trim())
      navigate(`/investigations/${created.id}`)
    } catch (err) {
      setCreateError(toError(err))
    }
  }

  return (
    <>
      <h1>Investigations</h1>
      <Card title="New investigation">
        <form className="filters" onSubmit={(e) => void create(e)}>
          <label className="grow">
            Title
            <input
              value={title}
              maxLength={512}
              placeholder="e.g. Phishing on ws-031"
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>
          <button type="submit" className="primary" disabled={!title.trim()}>
            Create
          </button>
        </form>
        {createError && <ErrorMessage error={createError} />}
      </Card>
      <Card>
        {error && <ErrorMessage error={error} />}
        {loading && !data && <Loading label="Loading investigations" />}
        {data && data.items.length === 0 && <Empty>No investigations yet.</Empty>}
        {data && data.items.length > 0 && (
          <>
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Alerts</th>
                  <th>Created</th>
                  <th>Last analysed</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((inv) => (
                  <tr key={inv.id}>
                    <td>
                      <Link to={`/investigations/${inv.id}`}>{inv.title}</Link>
                    </td>
                    <td>
                      <Badge value={inv.status} />
                    </td>
                    <td>{inv.alert_count}</td>
                    <td className="nowrap">{formatTime(inv.created_at)}</td>
                    <td className="nowrap">{formatTime(inv.analyzed_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination total={data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </>
  )
}

// --- workspace ------------------------------------------------------------------

function AddAlerts({ investigation, onAdded }: { investigation: InvestigationDetail; onAdded: () => void }) {
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<string[]>([])
  const [actionError, setActionError] = useState<Error>()
  const { data, error } = useApi(() => api.listAlerts({ limit: 10, offset }), [offset])
  const linked = new Set(investigation.alerts.map((a) => a.id))

  async function add() {
    setActionError(undefined)
    try {
      await api.addAlerts(investigation.id, selected)
      setSelected([])
      onAdded()
    } catch (err) {
      setActionError(toError(err))
    }
  }

  return (
    <details>
      <summary>Add alerts to this investigation</summary>
      {error && <ErrorMessage error={error} />}
      {actionError && <ErrorMessage error={actionError} />}
      {data && (
        <>
          <table>
            <tbody>
              {data.items.map((a) => (
                <tr key={a.id}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Select ${a.title}`}
                      disabled={linked.has(a.id)}
                      checked={linked.has(a.id) || selected.includes(a.id)}
                      onChange={(e) =>
                        setSelected((current) =>
                          e.target.checked ? [...current, a.id] : current.filter((id) => id !== a.id),
                        )
                      }
                    />
                  </td>
                  <td className="nowrap">{formatTime(a.timestamp)}</td>
                  <td>{a.title}</td>
                  <td>{a.host ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination total={data.total} limit={10} offset={offset} onChange={setOffset} />
          <button className="primary" disabled={selected.length === 0} onClick={() => void add()}>
            Add {selected.length || ''} selected
          </button>
        </>
      )}
    </details>
  )
}

function uniqueWithRules(findings: Detection[], pick: (f: Detection) => string[]) {
  const merged = new Map<string, string[]>()
  for (const finding of findings) {
    for (const text of pick(finding)) {
      const rules = merged.get(text) ?? []
      if (!rules.includes(finding.rule_id)) rules.push(finding.rule_id)
      merged.set(text, rules)
    }
  }
  return [...merged.entries()]
}

function Analysis({ investigation, analysis }: { investigation: InvestigationDetail; analysis: AnalysisOverview }) {
  const titles = new Map(investigation.alerts.map((a) => [a.id, a.title]))
  const label = (id: string) => `${shortId(id)} ${titles.get(id) ?? ''}`.trim()
  const correlation = analysis.correlation
  const recommendations = uniqueWithRules(investigation.findings, (f) => f.recommendations)
  const gaps = uniqueWithRules(investigation.findings, (f) => f.missing_information)

  return (
    <>
      <Card title="Timeline">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Alert</th>
              <th>Source</th>
              <th>Host</th>
              <th>User</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {analysis.timeline.map((t) => (
              <tr key={t.alert_id}>
                <td className="nowrap">{formatTime(t.timestamp)}</td>
                <td>
                  <Link to={`/alerts/${t.alert_id}`}>{t.title}</Link>
                </td>
                <td>{t.source}</td>
                <td>{t.host ?? '-'}</td>
                <td>{t.user ?? '-'}</td>
                <td>{t.rule_ids.join(', ') || '-'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <Card title={`Related activity (window ${correlation.settings.window.replace('PT', '').toLowerCase()})`}>
        <p className="muted">
          <strong>Confirmed</strong>: a specific shared fact links the alerts.{' '}
          <strong>Potential</strong>: shared context only (same host or user). Neither means the
          alerts are malicious or part of one incident.
        </p>
        {correlation.groups.length === 0 && <Empty>No related alerts were found.</Empty>}
        {correlation.groups.map((group) => (
          <div className="group" key={group.group_id}>
            <h3>
              <Badge value={group.strength} /> {group.summary}
            </h3>
            <ul>
              {group.links.map((link) => (
                <li key={`${link.earlier}-${link.later}`}>
                  <code>{label(link.earlier)}</code> → <code>{label(link.later)}</code>{' '}
                  <span className="muted">(+{Math.round(link.time_gap_seconds / 60)} min)</span>{' '}
                  <Badge value={link.strength} />
                  <ul>
                    {link.reasons.map((r) => (
                      <li key={`${r.kind}-${r.value}`}>
                        <strong>{r.kind.replace('_', ' ')}</strong>: {r.detail}
                      </li>
                    ))}
                    {link.notes.map((n) => (
                      <li key={n} className="muted">
                        Caveat: {n}
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </div>
        ))}
        {correlation.unrelated_alert_ids.length > 0 && (
          <p className="muted">
            Unrelated alerts: {correlation.unrelated_alert_ids.map(label).join('; ')}
          </p>
        )}
      </Card>

      <Card title={`Detection findings (${investigation.findings.length})`}>
        {investigation.findings.length === 0 ? (
          <Empty>
            No rule triggered. This does not mean the activity is benign; none of the rules matched
            the available evidence.
          </Empty>
        ) : (
          investigation.findings.map((f) => <FindingCard key={f.id} finding={f} showAlertLink />)
        )}
      </Card>

      <Card title={`MITRE ATT&CK® techniques (v${analysis.attack_version})`}>
        {analysis.attack_mappings.length === 0 ? (
          <Empty>No technique mapping is supported by the observed evidence.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Technique</th>
                <th>Tactic</th>
                <th>Rule</th>
                <th>Confidence</th>
                <th>Why this evidence shows it</th>
              </tr>
            </thead>
            <tbody>
              {analysis.attack_mappings.map((m) => (
                <tr key={`${m.result_id}-${m.technique_id}`}>
                  <td>
                    <SafeExternalLink href={m.reference}>
                      {m.technique_id} {m.technique_name}
                    </SafeExternalLink>
                  </td>
                  <td>{m.tactics.map((t) => t.name).join(', ')}</td>
                  <td className="nowrap">
                    <code>{m.rule_id}</code>
                  </td>
                  <td>
                    <ConfidenceBadge confidence={m.confidence} />
                    <div className="muted">{m.confidence_reason}</div>
                  </td>
                  <td>{m.rationale}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <div className="grid-2">
        <Card title="Recommendations">
          <ul>
            <li>Validate each finding against the original events before acting.</li>
            {recommendations.map(([text, rules]) => (
              <li key={text}>
                {text} <span className="muted">({rules.join(', ')})</span>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Additional evidence to collect">
          {gaps.length === 0 ? (
            <Empty>None identified by the triggered rules.</Empty>
          ) : (
            <ul>
              {gaps.map(([text, rules]) => (
                <li key={text}>
                  {text} <span className="muted">({rules.join(', ')})</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Threat intelligence used">
        {analysis.enrichment.length === 0 ? (
          <Empty>Enrichment was not run for this analysis.</Empty>
        ) : (
          <EnrichmentTable results={analysis.enrichment} />
        )}
      </Card>
    </>
  )
}

export function InvestigationWorkspace() {
  const { investigationId = '' } = useParams()
  const navigate = useNavigate()
  const { data: inv, error, loading, reload } = useApi(
    () => api.getInvestigation(investigationId),
    [investigationId],
  )
  const [enrich, setEnrich] = useState(true)
  const [windowMinutes, setWindowMinutes] = useState(60)
  const [busy, setBusy] = useState<string>()
  const [actionError, setActionError] = useState<Error>()

  async function run(label: string, action: () => Promise<unknown>) {
    setBusy(label)
    setActionError(undefined)
    try {
      await action()
    } catch (err) {
      setActionError(toError(err))
    } finally {
      setBusy(undefined)
    }
  }

  if (error) return <ErrorMessage error={error} />
  if (loading && !inv) return <Loading label="Loading investigation" />
  if (!inv) return null

  const stale = inv.analysis !== null && inv.status !== 'analyzed'

  return (
    <>
      <p className="breadcrumb">
        <Link to="/investigations">Investigations</Link> /
      </p>
      <h1>{inv.title}</h1>
      <Card
        title="Investigation"
        actions={
          <>
            <label className="inline">
              <input type="checkbox" checked={enrich} onChange={(e) => setEnrich(e.target.checked)} />{' '}
              Enrich
            </label>
            <label className="inline">
              Window (min){' '}
              <input
                type="number"
                min={0}
                max={10080}
                value={windowMinutes}
                onChange={(e) => setWindowMinutes(Number(e.target.value))}
                className="narrow"
              />
            </label>
            <button
              className="primary"
              disabled={!!busy || inv.alert_count === 0}
              onClick={() =>
                void run('analyze', async () => {
                  await api.analyze(inv.id, { enrich, window_minutes: windowMinutes })
                  reload()
                })
              }
            >
              {busy === 'analyze' ? 'Analysing…' : inv.analysis ? 'Re-run analysis' : 'Run analysis'}
            </button>
            {(['markdown', 'json'] as const).map((format) => (
              <button
                key={format}
                disabled={!!busy || inv.status !== 'analyzed'}
                onClick={() =>
                  void run(format, async () => {
                    const report = await api.createReport(inv.id, format)
                    navigate(`/reports/${report.id}`)
                  })
                }
              >
                {format === 'markdown' ? 'Markdown report' : 'JSON report'}
              </button>
            ))}
          </>
        }
      >
        <Fields
          rows={[
            ['Status', <Badge key="status" value={inv.status} />],
            ['Alerts', String(inv.alert_count)],
            ['Created', formatTime(inv.created_at)],
            ['Last analysed', formatTime(inv.analyzed_at)],
            ['Enrichment providers', inv.analysis?.providers.join(', ') || '-'],
          ]}
        />
        {inv.analysis?.providers.includes('mock') && (
          <p className="muted">Threat intelligence came from the mock provider (synthetic data).</p>
        )}
        {stale && (
          <p className="warning">
            Alerts were added after the last analysis. Re-run the analysis before generating a
            report.
          </p>
        )}
        {actionError && <ErrorMessage error={actionError} />}
        <AddAlerts investigation={inv} onAdded={reload} />
      </Card>

      <Card title={`Alerts (${inv.alerts.length})`}>
        {inv.alerts.length === 0 ? (
          <Empty>No alerts yet. Add alerts, then run the analysis.</Empty>
        ) : (
          <ul className="list">
            {inv.alerts.map((a) => (
              <li key={a.id}>
                <div className="list-main">
                  <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                  <span className="muted">
                    {formatTime(a.timestamp)} · {a.source}
                    {a.host ? ` · ${a.host}` : ''}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      {inv.analysis ? (
        <Analysis investigation={inv} analysis={inv.analysis} />
      ) : (
        <Card>
          <Empty>Not analysed yet.</Empty>
        </Card>
      )}

      <Card title={`Reports (${inv.reports.length})`}>
        {inv.reports.length === 0 ? (
          <Empty>No reports generated yet.</Empty>
        ) : (
          <ul className="list">
            {inv.reports.map((r) => (
              <li key={r.id}>
                <div className="list-main">
                  <Link to={`/reports/${r.id}`}>
                    {r.format === 'markdown' ? 'Markdown' : 'JSON'} report {shortId(r.id)}
                  </Link>
                  <span className="muted">
                    {formatTime(r.generated_at)} · {r.size_bytes.toLocaleString()} bytes
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  )
}
