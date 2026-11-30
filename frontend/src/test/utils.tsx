import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { AppRoutes } from '../App.tsx'

type Handler = (init: RequestInit | undefined, url: string) => unknown

export interface MockedCall {
  method: string
  url: string
  body: unknown
  headers: Headers
}

/**
 * Replace fetch with a router of canned API responses keyed by
 * "METHOD /path" (path without the /api prefix and query string).
 * A handler may return `{ status, body }` to simulate an error.
 */
export function mockApi(routes: Record<string, unknown | Handler>): MockedCall[] {
  const calls: MockedCall[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      const path = url.replace(/^\/api/, '').split('?')[0] ?? ''
      calls.push({
        method,
        url,
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
        headers: new Headers(init?.headers),
      })
      const key = `${method} ${path}`
      if (!(key in routes)) {
        return new Response(JSON.stringify({ detail: `no mock for ${key}`, errors: [] }), {
          status: 404,
        })
      }
      const route = routes[key]
      const result = typeof route === 'function' ? (route as Handler)(init, url) : route
      if (result && typeof result === 'object' && 'status' in result && 'body' in result) {
        const { status, body } = result as { status: number; body: unknown }
        return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status })
      }
      return new Response(typeof result === 'string' ? result : JSON.stringify(result), {
        status: 200,
      })
    }),
  )
  return calls
}

export function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  )
}
