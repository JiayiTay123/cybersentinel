// Colour theme: dark by default, light on request. The choice is a harmless
// preference, so it is kept in localStorage (unlike the API key).

export type Theme = 'dark' | 'light'

const STORAGE_KEY = 'cybersentinel.theme'

export function storedTheme(): Theme {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark' // storage unavailable (e.g. blocked): use the default
  }
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme
  try {
    localStorage.setItem(STORAGE_KEY, theme)
  } catch {
    // Not persisting is acceptable; the theme still applies to this page.
  }
}
