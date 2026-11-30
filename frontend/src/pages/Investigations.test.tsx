import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ALERT, INVESTIGATION } from '../test/fixtures.ts'
import { mockApi, renderAt } from '../test/utils.tsx'

const INV_PATH = `/investigations/${INVESTIGATION.id}`

test('lists investigations and creates a new one', async () => {
  const calls = mockApi({
    'GET /investigations': { items: [INVESTIGATION], total: 1, limit: 25, offset: 0 },
    'POST /investigations': { ...INVESTIGATION, id: 'new-id', title: 'New case', status: 'open' },
    'GET /investigations/new-id': {
      ...INVESTIGATION,
      id: 'new-id',
      title: 'New case',
      status: 'open',
      alerts: [],
      alert_count: 0,
      findings: [],
      analysis: null,
    },
    'GET /alerts': { items: [], total: 0, limit: 10, offset: 0 },
  })
  renderAt('/investigations')

  expect(await screen.findByRole('link', { name: INVESTIGATION.title })).toBeInTheDocument()
  const create = screen.getByRole('button', { name: 'Create' })
  expect(create).toBeDisabled()
  await userEvent.type(screen.getByLabelText('Title'), 'New case')
  await userEvent.click(create)

  expect(await screen.findByRole('heading', { name: 'New case' })).toBeInTheDocument()
  expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ title: 'New case' })
  expect(screen.getByRole('button', { name: 'Run analysis' })).toBeDisabled() // no alerts
  expect(screen.getByRole('button', { name: 'Markdown report' })).toBeDisabled()
})

test('workspace shows timeline, findings, ATT&CK and recommendations', async () => {
  mockApi({
    [`GET ${INV_PATH}`]: INVESTIGATION,
    'GET /alerts': { items: [ALERT], total: 1, limit: 10, offset: 0 },
  })
  renderAt(INV_PATH)

  expect(await screen.findByRole('heading', { name: INVESTIGATION.title })).toBeInTheDocument()
  expect(screen.getByText('Threat intelligence came from the mock provider (synthetic data).')).toBeInTheDocument()

  const timeline = screen.getByRole('heading', { name: 'Timeline' }).closest('section')
  expect(within(timeline as HTMLElement).getByText('CS-WIN-005')).toBeInTheDocument()

  const technique = screen.getByRole('link', { name: /T1204.002 User Execution: Malicious File/ })
  expect(technique).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1204/002')
  expect(technique).toHaveAttribute('rel', 'noopener noreferrer')

  const card = (name: string) =>
    screen.getByRole('heading', { name }).closest('section') as HTMLElement
  expect(within(card('Recommendations')).getByText('Identify how the file arrived.')).toBeInTheDocument()
  expect(within(card('Recommendations')).getByText('(CS-WIN-005)')).toBeInTheDocument()
  expect(
    within(card('Additional evidence to collect')).getByText(/Whether the user intended to run/),
  ).toBeInTheDocument()
  expect(screen.getByText('No related alerts were found.')).toBeInTheDocument()
})

test('ATT&CK references outside attack.mitre.org are not rendered as links', async () => {
  const [mapping] = INVESTIGATION.analysis?.attack_mappings ?? []
  mockApi({
    [`GET ${INV_PATH}`]: {
      ...INVESTIGATION,
      analysis: {
        ...INVESTIGATION.analysis,
        attack_mappings: [{ ...mapping, reference: 'javascript:alert(1)' }],
      },
    },
    'GET /alerts': { items: [], total: 0, limit: 10, offset: 0 },
  })
  renderAt(INV_PATH)
  await screen.findByRole('heading', { name: INVESTIGATION.title })
  expect(screen.queryByRole('link', { name: /T1204.002/ })).toBeNull()
  expect(screen.getByText(/T1204.002 User Execution/)).toBeInTheDocument()
})

test('runs the analysis with the chosen options', async () => {
  const calls = mockApi({
    [`GET ${INV_PATH}`]: INVESTIGATION,
    [`POST ${INV_PATH}/analyze`]: INVESTIGATION,
    'GET /alerts': { items: [], total: 0, limit: 10, offset: 0 },
  })
  renderAt(INV_PATH)
  await screen.findByRole('heading', { name: INVESTIGATION.title })

  await userEvent.click(screen.getByLabelText(/Enrich/))
  const windowInput = screen.getByLabelText(/Window/)
  await userEvent.clear(windowInput)
  await userEvent.type(windowInput, '30')
  await userEvent.click(screen.getByRole('button', { name: 'Re-run analysis' }))

  await screen.findByRole('button', { name: 'Re-run analysis' })
  const post = calls.find((c) => c.method === 'POST')
  expect(post?.url).toBe(`/api${INV_PATH}/analyze`)
  expect(post?.body).toEqual({ enrich: false, window_minutes: 30 })
})

test('adds selected alerts and warns when the analysis is out of date', async () => {
  const other = { ...ALERT, id: '66666666-6666-4666-8666-666666666666', title: 'Another alert' }
  const calls = mockApi({
    [`GET ${INV_PATH}`]: { ...INVESTIGATION, status: 'open' },
    'GET /alerts': { items: [ALERT, other], total: 2, limit: 10, offset: 0 },
    [`POST ${INV_PATH}/alerts`]: { added: [other.id], already_linked: [] },
  })
  renderAt(INV_PATH)

  expect(await screen.findByText(/Alerts were added after the last analysis/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Markdown report' })).toBeDisabled()

  await userEvent.click(screen.getByText('Add alerts to this investigation'))
  expect(await screen.findByLabelText(`Select ${ALERT.title}`)).toBeDisabled() // already linked
  await userEvent.click(screen.getByLabelText('Select Another alert'))
  await userEvent.click(screen.getByRole('button', { name: 'Add 1 selected' }))

  await screen.findByRole('heading', { name: INVESTIGATION.title })
  expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ alert_ids: [other.id] })
})
