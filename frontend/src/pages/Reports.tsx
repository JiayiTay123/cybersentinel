import { useEffect, useState } from 'react'
import Markdown, { type Components } from 'react-markdown'
import { Link, useParams } from 'react-router-dom'
import remarkGfm from 'remark-gfm'
import { api } from '../api/client.ts'
import { Card, ErrorMessage, Fields, Loading, SafeExternalLink } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { downloadText, sha256Hex } from '../lib/download.ts'
import { formatTime } from '../lib/format.ts'

// Reports contain attacker-influenced text. react-markdown never renders raw
// HTML when `skipHtml` is set, images are dropped, and only ATT&CK links are
// clickable; everything else stays plain text.
const MARKDOWN_COMPONENTS: Components = {
  a: ({ href, children }) => <SafeExternalLink href={href ?? ''}>{children}</SafeExternalLink>,
  img: () => null,
}

function Integrity({ content, expected }: { content: string; expected: string }) {
  const [actual, setActual] = useState<string>()
  useEffect(() => {
    let current = true
    void sha256Hex(content).then((hash) => {
      if (current) setActual(hash)
    })
    return () => {
      current = false
    }
  }, [content])
  if (!actual) return <span className="muted">checking…</span>
  return actual === expected ? (
    <span className="ok">verified: content matches the stored SHA-256</span>
  ) : (
    <span className="error-inline">MISMATCH: content does not match the stored SHA-256</span>
  )
}

export function ReportViewer() {
  const { reportId = '' } = useParams()
  const { data, error, loading } = useApi(async () => {
    const [meta, content] = await Promise.all([
      api.getReport(reportId),
      api.getReportContent(reportId),
    ])
    return { meta, content }
  }, [reportId])

  if (error) return <ErrorMessage error={error} />
  if (loading || !data) return <Loading label="Loading report" />

  const { meta, content } = data
  const isJson = meta.format === 'json'
  const filename = `cybersentinel-report-${meta.id}.${isJson ? 'json' : 'md'}`
  let pretty = content
  if (isJson) {
    try {
      pretty = JSON.stringify(JSON.parse(content), null, 2)
    } catch {
      // Show the stored text unchanged if it is not valid JSON.
    }
  }

  return (
    <>
      <p className="breadcrumb">
        <Link to={`/investigations/${meta.investigation_id}`}>Investigation</Link> / Report
      </p>
      <h1>{isJson ? 'JSON' : 'Markdown'} report</h1>
      <Card
        title="Report"
        actions={
          <button
            className="primary"
            onClick={() =>
              downloadText(filename, content, isJson ? 'application/json' : 'text/markdown')
            }
          >
            Download {isJson ? 'JSON' : 'Markdown'}
          </button>
        }
      >
        <Fields
          rows={[
            ['Generated', formatTime(meta.generated_at)],
            ['Size', `${meta.size_bytes.toLocaleString()} bytes`],
            ['SHA-256', <code key="sha">{meta.sha256}</code>],
            ['Integrity', <Integrity key="integrity" content={content} expected={meta.sha256} />],
          ]}
        />
        <p className="muted">
          To get the other format, generate it from the{' '}
          <Link to={`/investigations/${meta.investigation_id}`}>investigation</Link>.
        </p>
      </Card>
      <Card>
        {isJson ? (
          <pre className="report-json">{pretty}</pre>
        ) : (
          <div className="report-markdown">
            <Markdown remarkPlugins={[remarkGfm]} skipHtml components={MARKDOWN_COMPONENTS}>
              {content}
            </Markdown>
          </div>
        )}
      </Card>
    </>
  )
}
