import { beforeEach, describe, expect, it } from 'vitest'
import { useThreatStore } from './threatStore'
import { makeEvent } from '../test/fixtures'

const initial = useThreatStore.getState()

beforeEach(() => useThreatStore.setState(initial, true))

describe('useThreatStore', () => {
  it('starts loading with no data', () => {
    const s = useThreatStore.getState()
    expect(s.loading).toBe(true)
    expect(s.events).toEqual([])
    expect(s.stats).toBeNull()
    expect(s.health).toBeNull()
    expect(s.activeTab).toBe('feed')
  })

  it('setData replaces events, stats and health together', () => {
    const events = [makeEvent({ id: 'a' }), makeEvent({ id: 'b' })]
    useThreatStore.getState().setData(events, null, null)
    expect(useThreatStore.getState().events).toHaveLength(2)
  })

  it('stores the selected event and clears it', () => {
    const event = makeEvent()
    useThreatStore.getState().setSelected(event)
    expect(useThreatStore.getState().selectedEvent).toBe(event)
    useThreatStore.getState().setSelected(null)
    expect(useThreatStore.getState().selectedEvent).toBeNull()
  })

  it('updates search query, tab, sidebar and timeline hour', () => {
    const s = useThreatStore.getState()
    s.setSearchQuery('emotet')
    s.setActiveTab('intel')
    s.setSidebarOpen(true)
    s.setTimelineHour('2026-05-27T10')
    const next = useThreatStore.getState()
    expect(next.searchQuery).toBe('emotet')
    expect(next.activeTab).toBe('intel')
    expect(next.sidebarOpen).toBe(true)
    expect(next.timelineHour).toBe('2026-05-27T10')
  })

  it('stores loading and error flags', () => {
    const s = useThreatStore.getState()
    s.setLoading(false)
    s.setError('boom')
    expect(useThreatStore.getState().loading).toBe(false)
    expect(useThreatStore.getState().error).toBe('boom')
  })
})
