import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ALERT, ALERT_DETAIL, INDICATOR_DETAIL } from '../test/fixtures.ts'
import { mockApi, renderAt } from '../test/utils.tsx'

const PAGE = { items: [ALERT], total: 1, limit: 25, offset: 0 }

test('alert list renders rows and sends filters to the API', async () => {
  const calls = mockApi({ 'GET /alerts': PAGE })
  renderAt('/alerts')

  const link = await screen.findByRole('link', { name: ALERT.title })
  expect(link).toHaveAttribute('href', `/alerts/${ALERT.id}`)
  expect(screen.getByText('2026-11-28 08:55:03 UTC')).toBeInTheDocument()

  await userEvent.selectOptions(screen.getByLabelText('Severity'), 'high')
  await screen.findByRole('link', { name: ALERT.title })
  expect(calls.at(-1)?.url).toContain('severity=high')

  await userEvent.type(screen.getByLabelText('Host'), 'ws-031')
  await userEvent.click(screen.getByRole('button', { name: 'Filter' }))
  await screen.findByRole('link', { name: ALERT.title })
  expect(calls.at(-1)?.url).toContain('host=ws-031')
})

test('alert list paginates', async () => {
  const calls = mockApi({ 'GET /alerts': { ...PAGE, total: 60 } })
  renderAt('/alerts')
  await screen.findByText('Page 1 of 3 (60 total)')
  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  await screen.findByText('Page 2 of 3 (60 total)')
  expect(calls.at(-1)?.url).toContain('offset=25')
})

test('alert detail shows facts, indicators, findings and the original event', async () => {
  mockApi({ [`GET /alerts/${ALERT.id}`]: ALERT_DETAIL })
  renderAt(`/alerts/${ALERT.id}`)

  expect(await screen.findByRole('heading', { name: ALERT.title })).toBeInTheDocument()
  expect(screen.getByText('C:\\Users\\carol\\Downloads\\invoice-8812.exe /silent')).toBeInTheDocument()
  expect(
    screen.getByRole('link', { name: '44d88612fea8a8f36de82e1278abb02f' }),
  ).toHaveAttribute('href', '/indicators/44444444-4444-4444-8444-444444444444')

  const finding = screen.getByRole('article')
  expect(within(finding).getByText('CS-WIN-005')).toBeInTheDocument()
  expect(within(finding).getByText(/Why it matters/)).toBeInTheDocument()
  expect(within(finding).getByText('required')).toBeInTheDocument()
  expect(within(finding).getByText('Identify how the file arrived.')).toBeInTheDocument()
  expect(screen.getByText(/Show the original record/)).toBeInTheDocument()
})

test('attacker-controlled alert text is rendered as text, never as markup', async () => {
  const payload = '<img src=x onerror="alert(1)">'
  mockApi({
    [`GET /alerts/${ALERT.id}`]: { ...ALERT_DETAIL, title: payload, command_line: payload },
  })
  const { container } = renderAt(`/alerts/${ALERT.id}`)
  expect(await screen.findByRole('heading', { name: payload })).toBeInTheDocument()
  expect(container.querySelector('img[src="x"]')).toBeNull()
})

test('alert detail reports a missing alert', async () => {
  mockApi({})
  renderAt(`/alerts/${ALERT.id}`)
  expect(await screen.findByRole('alert')).toHaveTextContent(/no mock/)
})

test('indicator list filters by type', async () => {
  const calls = mockApi({
    'GET /indicators': {
      items: [INDICATOR_DETAIL],
      total: 1,
      limit: 25,
      offset: 0,
    },
  })
  renderAt('/indicators')
  await screen.findByRole('link', { name: INDICATOR_DETAIL.value })
  await userEvent.selectOptions(screen.getByLabelText('Type'), 'md5')
  await screen.findByRole('link', { name: INDICATOR_DETAIL.value })
  expect(calls.at(-1)?.url).toContain('type=md5')
})

test('indicator detail enriches on demand and shows provider results', async () => {
  const result = {
    indicator: { type: 'md5', value: INDICATOR_DETAIL.value, ip_scope: null },
    provider: 'mock',
    status: 'found',
    assessment: 'flagged',
    summary: '[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious',
    looked_up_at: '2026-12-01T00:00:00Z',
    from_cache: false,
    detections: 60,
    suspicious: 0,
    total_sources: 72,
    categories: [],
    tags: [],
    provider_last_analysis: null,
    reference: null,
    error: null,
  }
  const calls = mockApi({
    [`GET /indicators/${INDICATOR_DETAIL.id}`]: INDICATOR_DETAIL,
    [`POST /indicators/${INDICATOR_DETAIL.id}/enrich`]: [result],
  })
  renderAt(`/indicators/${INDICATOR_DETAIL.id}`)

  expect(await screen.findByText('No lookups yet.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Force fresh lookup' }))
  expect(await screen.findByText(/60 of 72 synthetic sources/)).toBeInTheDocument()
  expect(screen.getByText('synthetic data')).toBeInTheDocument()
  const post = calls.find((c) => c.method === 'POST')
  expect(post?.body).toEqual({ force: true })
})

test('indicator enrichment errors are shown', async () => {
  mockApi({
    [`GET /indicators/${INDICATOR_DETAIL.id}`]: INDICATOR_DETAIL,
    [`POST /indicators/${INDICATOR_DETAIL.id}/enrich`]: {
      status: 422,
      body: { detail: 'VIRUSTOTAL_API_KEY is not set.', errors: [] },
    },
  })
  renderAt(`/indicators/${INDICATOR_DETAIL.id}`)
  await userEvent.click(await screen.findByRole('button', { name: 'Enrich' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('VIRUSTOTAL_API_KEY is not set.')
})
