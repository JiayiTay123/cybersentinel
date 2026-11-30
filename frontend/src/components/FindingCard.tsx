import { Link } from 'react-router-dom'
import type { Detection } from '../api/types.ts'
import { ConfidenceBadge, SeverityBadge } from './ui.tsx'

/** One detection finding with its full explanation: why, evidence, gaps, next steps. */
export default function FindingCard({ finding, showAlertLink = false }: { finding: Detection; showAlertLink?: boolean }) {
  return (
    <article className="finding">
      <header className="finding-header">
        <h3>
          <code>{finding.rule_id}</code>
        </h3>
        <div className="list-badges">
          <SeverityBadge severity={finding.severity} />
          <ConfidenceBadge confidence={finding.confidence} />
        </div>
      </header>
      {showAlertLink && (
        <p className="muted">
          Alert <Link to={`/alerts/${finding.alert_id}`}>{finding.alert_id.slice(0, 8)}</Link>
        </p>
      )}
      <p>
        <strong>Why it matters:</strong> {finding.explanation}
      </p>
      <p className="muted">
        <strong>Confidence:</strong> {finding.confidence_reason}
      </p>
      <h4>Evidence</h4>
      <ul className="evidence">
        {finding.evidence.map((e, i) => (
          <li key={`${e.condition}-${i}`}>
            <span className={`badge badge-role-${e.role}`}>{e.role}</span>{' '}
            <code>{e.field ?? '-'}</code> = <code>{e.observed}</code>
            <div className="muted">
              {e.condition} ({e.reference})
            </div>
          </li>
        ))}
      </ul>
      {finding.missing_information.length > 0 && (
        <>
          <h4>Missing information</h4>
          <ul>
            {finding.missing_information.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        </>
      )}
      {finding.recommendations.length > 0 && (
        <>
          <h4>Next steps</h4>
          <ul>
            {finding.recommendations.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </>
      )}
      {finding.attack_techniques.length > 0 && (
        <p className="muted">ATT&amp;CK: {finding.attack_techniques.join(', ')}</p>
      )}
    </article>
  )
}
