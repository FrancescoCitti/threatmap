import type { ThreatEvent } from '../types/schema'

export function makeEvent(overrides: Partial<ThreatEvent> = {}): ThreatEvent {
  return {
    id: 'evt-1',
    ts: '2026-05-27T10:15:00Z',
    feed: 'feodo',
    type: 'c2',
    severity: 4,
    malware_family: 'Emotet',
    source: {
      ip: '203.0.113.7',
      country_code: 'US',
      country_name: 'United States',
      lat: 37.09,
      lon: -95.71,
      asn: 14061,
      as_org: 'EXAMPLE-ASN',
      ports: [],
      vulns: [],
      shodan_tags: [],
    },
    tlp: 'WHITE',
    tags: ['botnet', 'c2', 'emotet'],
    kev_match: false,
    ...overrides,
  }
}
