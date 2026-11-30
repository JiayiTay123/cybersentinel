// Thin, typed wrapper around the CyberSentinel REST API.
//
// Requests go to /api, which the Vite dev server proxies to the backend. If
// the API requires a key, the user enters it in the dashboard; it is kept in
// sessionStorage (cleared when the tab closes) and sent as X-API-Key.

import type {
  AlertDetail,
  AlertSummary,
  DashboardStats,
  EnrichmentResult,
  FieldError,
  IndicatorDetail,
  IndicatorSummary,
  InvestigationDetail,
  InvestigationSummary,
  Page,
  ReportMeta,
} from './types.ts'

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? '/api'
const KEY_STORAGE = 'cybersentinel.apiKey'

export class ApiError extends Error {
  readonly status: number
  readonly errors: FieldError[]

  constructor(status: number, message: string, errors: FieldError[] = []) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.errors = errors
  }
}

export function getApiKey(): string {
  return sessionStorage.getItem(KEY_STORAGE) ?? ''
}

export function setApiKey(key: string): void {
  if (key) sessionStorage.setItem(KEY_STORAGE, key)
  else sessionStorage.removeItem(KEY_STORAGE)
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  const key = getApiKey()
  if (key) headers.set('X-API-Key', key)
  if (init.body !== undefined) headers.set('Content-Type', 'application/json')

  let response: Response
  try {
    response = await fetch(`${BASE}${path}`, { ...init, headers })
  } catch {
    throw new ApiError(0, 'Cannot reach the CyberSentinel API. Is `cybersentinel serve` running?')
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`
    let errors: FieldError[] = []
    try {
      const body = (await response.json()) as { detail?: string; errors?: FieldError[] }
      detail = body.detail ?? detail
      errors = body.errors ?? []
    } catch {
      // Non-JSON error body (e.g. proxy error page): keep the generic message.
    }
    throw new ApiError(response.status, detail, errors)
  }
  return response
}

async function getJson<T>(path: string): Promise<T> {
  return (await (await request(path)).json()) as T
}

async function postJson<T>(path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method: 'POST' }
  if (body !== undefined) init.body = JSON.stringify(body)
  return (await (await request(path, init)).json()) as T
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

export interface ListParams {
  limit?: number
  offset?: number
}

export const api = {
  stats: () => getJson<DashboardStats>('/stats'),

  listAlerts: (p: ListParams & { severity?: string; host?: string; source?: string } = {}) =>
    getJson<Page<AlertSummary>>(`/alerts${query({ ...p })}`),
  getAlert: (id: string) => getJson<AlertDetail>(`/alerts/${encodeURIComponent(id)}`),
  importAlert: (record: unknown) =>
    postJson<{ created: boolean; alert: AlertDetail }>('/alerts', record),

  listIndicators: (p: ListParams & { type?: string } = {}) =>
    getJson<Page<IndicatorSummary>>(`/indicators${query({ ...p })}`),
  getIndicator: (id: string) => getJson<IndicatorDetail>(`/indicators/${encodeURIComponent(id)}`),
  enrichIndicator: (id: string, force = false) =>
    postJson<EnrichmentResult[]>(`/indicators/${encodeURIComponent(id)}/enrich`, { force }),

  listInvestigations: (p: ListParams & { status?: string } = {}) =>
    getJson<Page<InvestigationSummary>>(`/investigations${query({ ...p })}`),
  getInvestigation: (id: string) =>
    getJson<InvestigationDetail>(`/investigations/${encodeURIComponent(id)}`),
  createInvestigation: (title: string) =>
    postJson<InvestigationSummary>('/investigations', { title }),
  addAlerts: (id: string, alertIds: string[]) =>
    postJson<{ added: string[]; already_linked: string[] }>(
      `/investigations/${encodeURIComponent(id)}/alerts`,
      { alert_ids: alertIds },
    ),
  analyze: (id: string, options: { enrich?: boolean; window_minutes?: number } = {}) =>
    postJson<InvestigationDetail>(`/investigations/${encodeURIComponent(id)}/analyze`, options),
  createReport: (id: string, format: 'markdown' | 'json') =>
    postJson<ReportMeta>(`/investigations/${encodeURIComponent(id)}/reports`, { format }),

  getReport: (id: string) => getJson<ReportMeta>(`/reports/${encodeURIComponent(id)}`),
  getReportContent: async (id: string) =>
    (await request(`/reports/${encodeURIComponent(id)}/content`)).text(),
}
