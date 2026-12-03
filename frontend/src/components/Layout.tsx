import { useState, type FormEvent } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { getApiKey, setApiKey } from '../api/client.ts'
import { applyTheme, storedTheme, type Theme } from '../lib/theme.ts'

const NAV = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/alerts', label: 'Alerts' },
  { to: '/indicators', label: 'Indicators' },
  { to: '/investigations', label: 'Investigations' },
]

function ApiKeyForm() {
  const [value, setValue] = useState(getApiKey)
  const [saved, setSaved] = useState(false)

  function submit(event: FormEvent) {
    event.preventDefault()
    setApiKey(value.trim())
    setSaved(true)
  }

  return (
    <form className="api-key" onSubmit={submit}>
      <label htmlFor="api-key">API key (if required)</label>
      <input
        id="api-key"
        type="password"
        autoComplete="off"
        value={value}
        onChange={(e) => {
          setValue(e.target.value)
          setSaved(false)
        }}
      />
      <button type="submit">Save for this tab</button>
      {saved && <span className="muted">Saved; reload the page to use it.</span>}
    </form>
  )
}

function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(storedTheme)
  const next: Theme = theme === 'dark' ? 'light' : 'dark'
  return (
    <button
      type="button"
      className="theme-toggle"
      aria-label={`Switch to ${next} theme`}
      onClick={() => {
        applyTheme(next)
        setTheme(next)
      }}
    >
      {next === 'light' ? 'Light theme' : 'Dark theme'}
    </button>
  )
}

export default function Layout() {
  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" width="28" height="28" />
          <span>CyberSentinel</span>
        </div>
        <nav aria-label="Main">
          {NAV.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end}>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <ApiKeyForm />
        <ThemeToggle />
        <p className="sidebar-note">
          Automated findings are decision support. Validate them against the original events.
        </p>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  )
}
