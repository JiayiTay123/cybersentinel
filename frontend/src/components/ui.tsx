// Small presentational components shared by every page.
//
// All text is rendered through React, which escapes it; alert content is
// attacker-influenced, so nothing here uses dangerouslySetInnerHTML.

import type { ReactNode } from 'react'
import { ApiError } from '../api/client.ts'

export function Badge({ value, kind }: { value: string; kind?: string }) {
  return <span className={`badge badge-${kind ?? value}`}>{value}</span>
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge value={severity} kind={`sev-${severity}`} />
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  return <Badge value={`${confidence} confidence`} kind={`conf-${confidence}`} />
}

export function Card({ title, actions, children }: { title?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className="card-header">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function Loading({ label = 'Loading' }: { label?: string }) {
  return (
    <p className="muted" role="status">
      {label}…
    </p>
  )
}

export function ErrorMessage({ error }: { error: Error }) {
  const fields = error instanceof ApiError ? error.errors : []
  const hint =
    error instanceof ApiError && error.status === 401
      ? ' Enter the API key in the sidebar.'
      : ''
  return (
    <div className="error" role="alert">
      <strong>{error.message}</strong>
      {hint}
      {fields.length > 0 && (
        <ul>
          {fields.map((f) => (
            <li key={`${f.field}:${f.message}`}>
              <code>{f.field}</code>: {f.message}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="muted empty">{children}</p>
}

export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number
  limit: number
  offset: number
  onChange: (offset: number) => void
}) {
  if (total <= limit) return null
  const page = Math.floor(offset / limit) + 1
  const pages = Math.ceil(total / limit)
  return (
    <nav className="pagination" aria-label="Pagination">
      <button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Previous
      </button>
      <span>
        Page {page} of {pages} ({total} total)
      </span>
      <button disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
      </button>
    </nav>
  )
}

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
  const shown = rows.filter(([, value]) => value !== null && value !== undefined && value !== '')
  return (
    <dl className="fields">
      {shown.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** Only ATT&CK pages are rendered as clickable links; everything else is text. */
export function SafeExternalLink({ href, children }: { href: string; children: ReactNode }) {
  if (!href.startsWith('https://attack.mitre.org/')) return <span>{children}</span>
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  )
}
