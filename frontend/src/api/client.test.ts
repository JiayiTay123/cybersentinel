import { ApiError, api, setApiKey } from './client.ts'
import { mockApi } from '../test/utils.tsx'
import { vi } from 'vitest'

test('sends the API key header only when one is stored', async () => {
  const calls = mockApi({ 'GET /stats': {} })
  await api.stats()
  expect(calls[0]?.headers.has('X-API-Key')).toBe(false)

  setApiKey('test-api-key-0123456789')
  await api.stats()
  expect(calls[1]?.headers.get('X-API-Key')).toBe('test-api-key-0123456789')
})

test('builds query strings and skips empty parameters', async () => {
  const calls = mockApi({ 'GET /alerts': { items: [], total: 0, limit: 25, offset: 0 } })
  await api.listAlerts({ limit: 25, offset: 0, severity: 'high', host: '' })
  expect(calls[0]?.url).toBe('/api/alerts?limit=25&offset=0&severity=high')
})

test('encodes path segments', async () => {
  const calls = mockApi({})
  await expect(api.getAlert('a/b?c')).rejects.toBeInstanceOf(ApiError)
  expect(calls[0]?.url).toBe('/api/alerts/a%2Fb%3Fc')
})

test('turns error responses into ApiError with field errors', async () => {
  mockApi({
    'POST /alerts': {
      status: 422,
      body: {
        detail: 'alert failed validation',
        errors: [{ field: 'timestamp', message: 'invalid' }],
      },
    },
  })
  const error = await api.importAlert({}).catch((e: unknown) => e)
  expect(error).toBeInstanceOf(ApiError)
  expect((error as ApiError).status).toBe(422)
  expect((error as ApiError).message).toBe('alert failed validation')
  expect((error as ApiError).errors).toEqual([{ field: 'timestamp', message: 'invalid' }])
})

test('reports an unreachable API clearly', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('Failed to fetch'))))
  const error = await api.stats().catch((e: unknown) => e)
  expect((error as ApiError).status).toBe(0)
  expect((error as ApiError).message).toMatch(/cybersentinel serve/)
})

test('non-JSON error bodies keep a generic message', async () => {
  mockApi({ 'GET /stats': { status: 502, body: '<html>Bad gateway</html>' } })
  await expect(api.stats()).rejects.toThrow('Request failed (502)')
})
