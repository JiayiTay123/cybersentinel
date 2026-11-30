import { render, screen } from '@testing-library/react'
import App from './App.tsx'

test('renders the application name', () => {
  render(<App />)
  expect(screen.getByRole('heading', { name: 'CyberSentinel' })).toBeInTheDocument()
})
