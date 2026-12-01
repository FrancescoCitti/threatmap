import { describe, expect, it } from 'vitest'
import {
  PipelineHealthSchema,
  ThreatDataSchema,
  ThreatEventSchema,
  ThreatStatsSchema,
} from './schema'
import { makeEvent } from '../test/fixtures'
import threats from '../../public/data/threats-24h.json'
import stats from '../../public/data/stats-latest.json'
import health from '../../public/data/pipeline-health.json'

describe('published data files', () => {
  it('threats-24h.json matches ThreatDataSchema', () => {
    expect(ThreatDataSchema.safeParse(threats).success).toBe(true)
  })

  it('stats-latest.json matches ThreatStatsSchema', () => {
    expect(ThreatStatsSchema.safeParse(stats).success).toBe(true)
  })

  it('pipeline-health.json matches PipelineHealthSchema', () => {
    expect(PipelineHealthSchema.safeParse(health).success).toBe(true)
  })
})

describe('ThreatEventSchema', () => {
  it('fills defaults for optional enrichment fields', () => {
    const { source, ...rest } = makeEvent()
    const { ports, vulns, shodan_tags, ...geo } = source
    void ports, void vulns, void shodan_tags
    const { kev_match, ...event } = rest
    void kev_match

    const parsed = ThreatEventSchema.parse({ ...event, source: geo })
    expect(parsed.source.ports).toEqual([])
    expect(parsed.source.vulns).toEqual([])
    expect(parsed.source.shodan_tags).toEqual([])
    expect(parsed.kev_match).toBe(false)
  })

  it('rejects an unknown feed', () => {
    expect(ThreatEventSchema.safeParse({ ...makeEvent(), feed: 'nope' }).success).toBe(false)
  })

  it('rejects a severity outside 1 to 4', () => {
    expect(ThreatEventSchema.safeParse({ ...makeEvent(), severity: 5 }).success).toBe(false)
  })

  it('rejects an unknown TLP marking', () => {
    expect(ThreatEventSchema.safeParse({ ...makeEvent(), tlp: 'RED' }).success).toBe(false)
  })
})

describe('PipelineHealthSchema', () => {
  it('accepts a record of feed statuses keyed by feed name', () => {
    const result = PipelineHealthSchema.safeParse({
      generated_at: '2026-05-27T10:00:00Z',
      feeds: {
        feodo: { last_run: '2026-05-27T10:00:00Z', status: 'ok', count: 3, error: null },
        dshield: { last_run: null, status: 'pending', count: 0 },
      },
    })
    expect(result.success).toBe(true)
  })

  it('rejects an unknown feed status', () => {
    const result = PipelineHealthSchema.safeParse({
      generated_at: 'x',
      feeds: { feodo: { last_run: null, status: 'broken', count: 0 } },
    })
    expect(result.success).toBe(false)
  })
})
