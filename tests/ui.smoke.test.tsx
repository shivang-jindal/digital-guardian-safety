import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'

import { service } from '../src/state/useSafety'
import { App } from '../src/ui/App'

beforeEach(() => {
  localStorage.clear()
  service.clearAll()
})

describe('App rendering', () => {
  it('renders first-run onboarding without crashing', () => {
    render(<App />)
    expect(screen.getByText('Digital Guardian Safety')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Create workspace' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Load demo data' })).toBeTruthy()
    expect(screen.getByText(/not antivirus/)).toBeTruthy()
  })

  it('creates a workspace and shows the dashboard', () => {
    render(<App />)
    fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }))
    expect(screen.getByText(/My safety workspace/)).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Run a verification' })).toBeTruthy()
    expect(screen.getByText('Visible limits')).toBeTruthy()
  })

  it('runs a privacy verification and opens the result view', async () => {
    render(<App />)
    fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }))
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }))
    fireEvent.click(screen.getByRole('button', { name: 'privacy' }))
    fireEvent.change(screen.getByPlaceholderText(/Paste text that may contain/), {
      target: { value: 'Reach bob@example.org about the invoice.' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Run local verification' }))

    expect(await screen.findByRole('button', { name: 'Export JSON report' })).toBeTruthy()
    expect(screen.getByText(/privacy pattern/i)).toBeTruthy()
    // The raw address must never reach the rendered record.
    expect(screen.queryByText(/bob@example\.org/)).toBeNull()
  })
})
