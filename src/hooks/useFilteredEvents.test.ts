import { act } from 'react'
import { beforeEach, describe, expect, it } from 'vitest'
import { useFilteredEvents } from './useFilteredEvents'
import { useThreatStore } from '../stores/threatStore'
import { makeEvent } from '../test/fixtures'
import { renderHook } from '../test/renderHook'

const emotet = makeEvent({ id: 'emotet', ts: '2026-05-27T10:15:00Z' })
const scanner = makeEvent({
  id: 'scan',
  ts: '2026-05-27T11:30:00Z',
  feed: 'dshield',
  type: 'scanner',
  severity: 1,
  malware_family: undefined,
  tags: ['scanner', 'honeypot'],
  source: { ...makeEvent().source, ip: '198.51.100.9', country_code: 'DE', country_name: 'Germany', as_org: 'HETZNER' },
})

const initial = useThreatStore.getState()
beforeEach(() => useThreatStore.setState({ ...initial, events: [emotet, scanner] }, true))

function ids() {
  const { result } = renderHook(useFilteredEvents)
  return () => result.current.map(e => e.id)
}

function set(patch: Partial<ReturnType<typeof useThreatStore.getState>>) {
  act(() => useThreatStore.setState(patch))
}

describe('useFilteredEvents', () => {
  it('returns all events when there is no filter', () => {
    expect(ids()()).toEqual(['emotet', 'scan'])
  })

  it('filters by timeline hour', () => {
    const get = ids()
    set({ timelineHour: '2026-05-27T11' })
    expect(get()).toEqual(['scan'])
  })

  it('matches a search token against country, IP and feed', () => {
    const get = ids()
    set({ searchQuery: 'germany' })
    expect(get()).toEqual(['scan'])
    set({ searchQuery: '203.0.113.7' })
    expect(get()).toEqual(['emotet'])
    set({ searchQuery: 'dshield' })
    expect(get()).toEqual(['scan'])
  })

  it('matches severity words', () => {
    const get = ids()
    set({ searchQuery: 'critical' })
    expect(get()).toEqual(['emotet'])
    set({ searchQuery: 'low' })
    expect(get()).toEqual(['scan'])
  })

  it('requires every token to match (AND)', () => {
    const get = ids()
    set({ searchQuery: 'emotet germany' })
    expect(get()).toEqual([])
    set({ searchQuery: 'emotet united' })
    expect(get()).toEqual(['emotet'])
  })

  it('matches the threat actor attributed to the malware family', () => {
    const get = ids()
    set({ searchQuery: 'ta542' })
    expect(get()).toEqual(['emotet'])
  })

  it('ignores case and surrounding whitespace', () => {
    const get = ids()
    set({ searchQuery: '  GERMANY  ' })
    expect(get()).toEqual(['scan'])
  })

  it('combines timeline hour and search', () => {
    const get = ids()
    set({ timelineHour: '2026-05-27T10', searchQuery: 'germany' })
    expect(get()).toEqual([])
  })
})
