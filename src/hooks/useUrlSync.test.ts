import { act } from 'react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { useUrlSync } from './useUrlSync'
import { useThreatStore } from '../stores/threatStore'
import { renderHook } from '../test/renderHook'

const initial = useThreatStore.getState()
let unmount: (() => void) | undefined

beforeEach(() => {
  useThreatStore.setState(initial, true)
  window.history.replaceState(null, '', '/')
})
afterEach(() => unmount?.())

function mount() {
  unmount = renderHook(useUrlSync).unmount
}

describe('useUrlSync', () => {
  it('restores search query and tab from the URL hash on mount', () => {
    window.location.hash = '#q=emotet&tab=intel'
    mount()
    expect(useThreatStore.getState().searchQuery).toBe('emotet')
    expect(useThreatStore.getState().activeTab).toBe('intel')
  })

  it('ignores an unknown tab value', () => {
    window.location.hash = '#tab=bogus'
    mount()
    expect(useThreatStore.getState().activeTab).toBe('feed')
  })

  it('writes the hash when the search query changes', () => {
    mount()
    act(() => useThreatStore.getState().setSearchQuery('qakbot'))
    expect(window.location.hash).toBe('#q=qakbot')
  })

  it('omits the tab from the hash when it is the default feed tab', () => {
    mount()
    act(() => useThreatStore.getState().setActiveTab('attack'))
    expect(window.location.hash).toBe('#tab=attack')
    act(() => useThreatStore.getState().setActiveTab('feed'))
    expect(window.location.hash).toBe('')
  })

  it('updates the store on hashchange', () => {
    mount()
    window.location.hash = '#q=trickbot&tab=export'
    act(() => {
      window.dispatchEvent(new HashChangeEvent('hashchange'))
    })
    expect(useThreatStore.getState().searchQuery).toBe('trickbot')
    expect(useThreatStore.getState().activeTab).toBe('export')
  })
})
