import { useCallback, useEffect, useState } from 'react'

export interface ApiState<T> {
  data: T | undefined
  error: Error | undefined
  loading: boolean
  reload: () => void
}

interface Settled<T> {
  key: string
  data?: T
  error?: Error
}

/**
 * Run an API call whenever `deps` change and expose its state.
 *
 * Each request has a key built from its dependencies. `loading` is derived
 * (the latest settled result belongs to an older key) rather than stored, so
 * state is only set when a response arrives, and responses to superseded
 * requests are ignored.
 */
export function useApi<T>(load: () => Promise<T>, deps: readonly unknown[]): ApiState<T> {
  const [version, setVersion] = useState(0)
  const [settled, setSettled] = useState<Settled<T>>()
  const reload = useCallback(() => setVersion((v) => v + 1), [])
  const key = JSON.stringify([...deps, version])

  useEffect(() => {
    let current = true
    load().then(
      (data) => {
        if (current) setSettled({ key, data })
      },
      (err: unknown) => {
        if (current) setSettled({ key, error: err instanceof Error ? err : new Error(String(err)) })
      },
    )
    return () => {
      current = false
    }
    // `load` is a new closure each render; `key` captures what it depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  const loading = settled?.key !== key
  return {
    data: settled?.data,
    error: loading ? undefined : settled?.error,
    loading,
    reload,
  }
}
