import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { applyTheme, storedTheme } from '../lib/theme.ts'
import { STATS } from '../test/fixtures.ts'
import { mockApi, renderAt } from '../test/utils.tsx'

test('shows totals, severity bars and recent activity from the API', async () => {
  mockApi({ 'GET /stats': STATS })
  renderAt('/')

  expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
  const alertsTile = screen.getByRole('link', { name: /3\s*Alerts/ })
  expect(alertsTile).toHaveAttribute('href', '/alerts')
  expect(screen.getByRole('link', { name: /4\s*Detection findings/ })).toBeInTheDocument()

  const bars = screen.getByRole('list', { name: 'Alerts by reported severity' })
  const high = within(bars).getByTitle('high: 1')
  expect(high).toHaveTextContent('high')
  expect(high).toHaveTextContent('1')

  expect(
    screen.getByRole('link', { name: /CS-WIN-005 Executable run from a user's Downloads/ }),
  ).toHaveAttribute('href', `/investigations/${STATS.recent_findings[0]?.investigation_id}`)
  expect(
    screen.getByRole('link', { name: 'Downloaded file executed from user profile' }),
  ).toBeInTheDocument()
})

test('explains empty states', async () => {
  mockApi({
    'GET /stats': {
      ...STATS,
      total_alerts: 0,
      total_findings: 0,
      recent_alerts: [],
      recent_findings: [],
    },
  })
  renderAt('/')
  expect(await screen.findByText(/No alerts stored/)).toBeInTheDocument()
  expect(screen.getByText(/Analyse an investigation/)).toBeInTheDocument()
})

test('shows API errors with a hint for missing keys', async () => {
  mockApi({ 'GET /stats': { status: 401, body: { detail: 'missing or invalid API key', errors: [] } } })
  renderAt('/')
  const alert = await screen.findByRole('alert')
  expect(alert).toHaveTextContent('missing or invalid API key')
  expect(alert).toHaveTextContent('Enter the API key in the sidebar')
})

test('unknown routes show a not-found page inside the layout', async () => {
  mockApi({})
  renderAt('/nope')
  expect(screen.getByRole('heading', { name: 'Not found' })).toBeInTheDocument()
  expect(screen.getByRole('navigation', { name: 'Main' })).toBeInTheDocument()
})

test('the theme toggle switches between dark and light and remembers the choice', async () => {
  applyTheme(storedTheme())
  expect(document.documentElement.dataset.theme).toBe('dark') // default

  mockApi({ 'GET /stats': STATS })
  renderAt('/')
  await userEvent.click(await screen.findByRole('button', { name: 'Switch to light theme' }))
  expect(document.documentElement.dataset.theme).toBe('light')
  expect(storedTheme()).toBe('light')

  await userEvent.click(screen.getByRole('button', { name: 'Switch to dark theme' }))
  expect(document.documentElement.dataset.theme).toBe('dark')
  expect(storedTheme()).toBe('dark')
})
