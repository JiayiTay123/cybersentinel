import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { sha256Hex } from '../lib/download.ts'
import { INVESTIGATION } from '../test/fixtures.ts'
import { mockApi, renderAt } from '../test/utils.tsx'

const INV_PATH = `/investigations/${INVESTIGATION.id}`
const REPORT_ID = '77777777-7777-4777-8777-777777777777'

function meta(format: 'markdown' | 'json', content: string, hash: string) {
  return {
    id: REPORT_ID,
    investigation_id: INVESTIGATION.id,
    format,
    generated_at: '2026-12-01T00:00:02Z',
    sha256: hash,
    size_bytes: content.length,
    content_url: `/reports/${REPORT_ID}/content`,
  }
}

async function serve(format: 'markdown' | 'json', content: string, hash?: string) {
  const digest = hash ?? (await sha256Hex(content))
  return mockApi({
    [`GET /reports/${REPORT_ID}`]: meta(format, content, digest),
    [`GET /reports/${REPORT_ID}/content`]: content,
  })
}

const MARKDOWN = [
  '# Investigation report: Phishing',
  '',
  '| Technique | Name |',
  '|---|---|',
  '| [T1204.002](https://attack.mitre.org/techniques/T1204/002) | Malicious File |',
  '',
].join('\n')

test('generating a report opens the report viewer', async () => {
  const report = {
    id: '55555555-5555-4555-8555-555555555555',
    investigation_id: INVESTIGATION.id,
    format: 'markdown',
    generated_at: '2026-12-01T00:00:02Z',
    sha256: 'b'.repeat(64),
    size_bytes: 1234,
    content_url: '/reports/55555555-5555-4555-8555-555555555555/content',
  }
  mockApi({
    [`GET ${INV_PATH}`]: INVESTIGATION,
    [`POST ${INV_PATH}/reports`]: report,
    [`GET /reports/${report.id}`]: report,
    [`GET /reports/${report.id}/content`]: '# Investigation report: test',
    'GET /alerts': { items: [], total: 0, limit: 10, offset: 0 },
  })
  renderAt(INV_PATH)
  await userEvent.click(await screen.findByRole('button', { name: 'Markdown report' }))
  expect(await screen.findByRole('heading', { name: 'Investigation report: test' })).toBeInTheDocument()
})

test('renders a Markdown report with tables and verifies its hash', async () => {
  await serve('markdown', MARKDOWN)
  renderAt(`/reports/${REPORT_ID}`)
  expect(await screen.findByRole('heading', { name: 'Investigation report: Phishing' })).toBeInTheDocument()
  expect(screen.getByRole('cell', { name: 'Malicious File' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'T1204.002' })).toHaveAttribute(
    'href',
    'https://attack.mitre.org/techniques/T1204/002',
  )
  expect(await screen.findByText(/verified: content matches/)).toBeInTheDocument()
})

test('flags content that does not match the stored hash', async () => {
  await serve('markdown', MARKDOWN, '0'.repeat(64))
  renderAt(`/reports/${REPORT_ID}`)
  expect(await screen.findByText(/MISMATCH/)).toBeInTheDocument()
})

test('hostile Markdown stays inert', async () => {
  const hostile = [
    '# Hostile report',
    '',
    '<script>window.pwned = true</script>',
    '<img src=x onerror="window.pwned = true">',
    '',
    '[click](javascript:alert(1)) [phish](https://evil.example/login)',
    '',
    '![tracker](https://evil.example/pixel.png)',
  ].join('\n')
  await serve('markdown', hostile)
  const { container } = renderAt(`/reports/${REPORT_ID}`)
  await screen.findByRole('heading', { name: 'Hostile report' })
  expect(container.querySelector('script')).toBeNull()
  expect(container.querySelector('img[src="x"]')).toBeNull()
  expect(container.querySelector('img[src*="evil.example"]')).toBeNull()
  expect(screen.queryByRole('link', { name: 'click' })).toBeNull()
  expect(screen.queryByRole('link', { name: 'phish' })).toBeNull()
  expect(screen.getByText('phish')).toBeInTheDocument() // shown as text
})

test('JSON reports are pretty-printed', async () => {
  const content = JSON.stringify({ summary: { title: 'Phishing' }, facts: { alerts: [] } })
  await serve('json', content)
  renderAt(`/reports/${REPORT_ID}`)
  expect(await screen.findByRole('heading', { name: 'JSON report' })).toBeInTheDocument()
  expect(screen.getByText(/"title": "Phishing"/)).toBeInTheDocument()
})

test('downloads the report content with its own file name', async () => {
  await serve('markdown', MARKDOWN)
  const createObjectURL = vi.fn(() => 'blob:report')
  const revokeObjectURL = vi.fn()
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL }))
  const clicks: string[] = []
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    clicks.push(this.download)
  })

  renderAt(`/reports/${REPORT_ID}`)
  await userEvent.click(await screen.findByRole('button', { name: 'Download Markdown' }))
  expect(clicks).toEqual([`cybersentinel-report-${REPORT_ID}.md`])
  const blob = (createObjectURL.mock.calls[0] as unknown[] | undefined)?.[0] as Blob
  expect(await blob.text()).toBe(MARKDOWN)
  expect(revokeObjectURL).toHaveBeenCalledWith('blob:report')
})

test('sha256Hex matches the standard SHA-256 test vector', async () => {
  // FIPS 180-2 example: SHA-256("abc")
  expect(await sha256Hex('abc')).toBe(
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  )
})
