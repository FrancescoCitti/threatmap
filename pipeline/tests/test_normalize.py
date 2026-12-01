import re

import pytest

from normalize import (
    _coerce_ts,
    normalize_blocklist_de,
    normalize_cins,
    normalize_dshield,
    normalize_emerging_threats,
    normalize_feodo,
    normalize_threatfox,
)

FEEDS = {"feodo", "dshield", "malwarebazaar", "threatfox", "urlhaus",
         "emerging_threats", "blocklist_de", "cins"}
TYPES = {"c2", "scanner", "malware_drop", "ioc", "botnet"}
ID_RE = re.compile(r"^[0-9a-f]{16}$")


def assert_valid_event(e: dict) -> None:
    """Mirror the required fields of ThreatEventSchema in src/types/schema.ts."""
    assert ID_RE.match(e["id"])
    assert e["ts"].endswith("Z") or "+" in e["ts"]
    assert e["feed"] in FEEDS
    assert e["type"] in TYPES
    assert e["severity"] in (1, 2, 3, 4)
    assert e["tlp"] in ("WHITE", "GREEN")
    assert isinstance(e["tags"], list)
    src = e["source"]
    for key in ("ip", "country_code", "country_name"):
        assert isinstance(src[key], str)
    assert isinstance(src["lat"], float) and isinstance(src["lon"], float)


class TestCoerceTs:
    def test_falls_back_when_missing(self):
        assert _coerce_ts(None, "FB") == "FB"
        assert _coerce_ts("", "FB") == "FB"

    def test_iso_without_zone_gets_z(self):
        assert _coerce_ts("2024-01-15T10:30:00", "FB") == "2024-01-15T10:30:00Z"

    def test_iso_with_zone_is_kept(self):
        assert _coerce_ts("2024-01-15T10:30:00Z", "FB") == "2024-01-15T10:30:00Z"
        assert _coerce_ts("2024-01-15T10:30:00+02:00", "FB") == "2024-01-15T10:30:00+02:00"

    def test_threatfox_format(self):
        assert _coerce_ts("2024-01-15 10:30:00 UTC", "FB") == "2024-01-15T10:30:00Z"

    def test_date_only(self):
        assert _coerce_ts("2024-01-15", "FB") == "2024-01-15T00:00:00Z"

    def test_unparseable_falls_back(self):
        assert _coerce_ts("yesterday", "FB") == "FB"


class TestFeodo:
    entry = {"ip_address": "203.0.113.7", "country": "us", "malware": "Emotet",
             "as_number": "14061", "as_name": "EXAMPLE", "status": "offline",
             "last_online": "2024-01-15"}

    def test_maps_fields(self):
        [e] = normalize_feodo([self.entry])
        assert_valid_event(e)
        assert e["feed"] == "feodo" and e["type"] == "c2"
        assert e["source"]["country_code"] == "US"
        assert e["source"]["asn"] == 14061
        assert e["source"]["as_org"] == "EXAMPLE"
        assert e["ts"] == "2024-01-15T00:00:00Z"
        assert e["tags"] == ["botnet", "c2", "emotet"]
        assert e["mitre_ttps"] == ["T1566.001", "T1055", "T1071.001"]

    def test_online_raises_severity_capped_at_four(self):
        [offline] = normalize_feodo([self.entry])
        [online] = normalize_feodo([{**self.entry, "status": "Online"}])
        assert offline["severity"] == 4 and online["severity"] == 4
        [rat] = normalize_feodo([{**self.entry, "malware": "AsyncRAT", "status": "online"}])
        assert rat["severity"] == 3

    def test_skips_entries_without_ip(self):
        assert normalize_feodo([{"malware": "Emotet"}, {"ip_address": " "}]) == []

    def test_id_is_stable_and_depends_on_malware(self):
        [a] = normalize_feodo([self.entry])
        [b] = normalize_feodo([self.entry])
        [c] = normalize_feodo([{**self.entry, "malware": "QakBot"}])
        assert a["id"] == b["id"] and a["id"] != c["id"]


class TestDshield:
    @pytest.mark.parametrize("attacks,expected", [(10, 1), (500, 2), (2000, 3), (5000, 4)])
    def test_severity_thresholds(self, attacks, expected):
        [e] = normalize_dshield([{"ip": "198.51.100.9", "attacks": attacks}], {})
        assert_valid_event(e)
        assert e["severity"] == expected

    def test_uses_geo_and_parses_asn(self):
        geo = {"198.51.100.9": {"countryCode": "de", "country": "Germany", "lat": 51.0,
                                "lon": 9.0, "as": "AS24940 Hetzner Online GmbH"}}
        [e] = normalize_dshield([{"ip": "198.51.100.9", "attacks": 1}], geo)
        assert e["source"]["country_code"] == "DE"
        assert e["source"]["asn"] == 24940
        assert e["source"]["as_org"] == "Hetzner Online GmbH"

    def test_falls_back_to_unknown_country_without_geo(self):
        [e] = normalize_dshield([{"ip": "198.51.100.9", "attacks": 1}], {})
        assert e["source"]["country_code"] == "XX"
        assert e["source"]["asn"] is None

    def test_skips_entries_without_ip(self):
        assert normalize_dshield([{"attacks": 5}], {}) == []


class TestThreatfox:
    entry = {"ioc": "203.0.113.7:443", "malware_printable": "Qakbot",
             "confidence_level": 75, "threat_type": "botnet_cc",
             "first_seen": "2024-01-15 10:30:00 UTC", "tags": ["qakbot", 7]}

    def test_maps_fields_and_aliases_family(self):
        [e] = normalize_threatfox([self.entry], {})
        assert_valid_event(e)
        assert e["source"]["ip"] == "203.0.113.7"
        assert e["malware_family"] == "QakBot"
        assert e["type"] == "c2"
        assert e["ts"] == "2024-01-15T10:30:00Z"
        assert e["tags"] == ["threatfox", "qakbot"]

    def test_severity_is_max_of_malware_and_confidence(self):
        [e] = normalize_threatfox([self.entry], {})
        assert e["severity"] == 4
        [low] = normalize_threatfox(
            [{**self.entry, "malware_printable": "Mystery", "confidence_level": 20}], {})
        assert low["severity"] == 1

    def test_non_ip_iocs_are_skipped(self):
        assert normalize_threatfox([{"ioc": "evil.example.com:80"}, {"ioc": ""}], {}) == []

    def test_non_c2_threat_type_is_ioc(self):
        [e] = normalize_threatfox([{**self.entry, "threat_type": "payload_delivery"}], {})
        assert e["type"] == "ioc"

    @pytest.mark.xfail(strict=True, reason=(
        "Unknown malware yields malware_family=None, which serialises to JSON null; "
        "the frontend schema is z.string().optional() and rejects null, so the whole "
        "dataset would silently fail to load"))
    def test_unknown_malware_omits_family_instead_of_null(self):
        [e] = normalize_threatfox([{"ioc": "203.0.113.7:443"}], {})
        assert e.get("malware_family", "absent") != None  # noqa: E711


@pytest.mark.parametrize("fn,feed,tag", [
    (normalize_emerging_threats, "emerging_threats", "emerging-threats"),
    (normalize_blocklist_de, "blocklist_de", "blocklist-de"),
    (normalize_cins, "cins", "cins-score"),
])
class TestIpBlocklists:
    def test_valid_ips_become_scanner_events(self, fn, feed, tag):
        events = fn(["203.0.113.7", "198.51.100.9"], {})
        assert len(events) == 2
        for e in events:
            assert_valid_event(e)
            assert e["feed"] == feed and e["type"] == "scanner" and e["severity"] == 2
            assert tag in e["tags"]

    def test_invalid_entries_are_skipped(self, fn, feed, tag):
        assert fn(["", "not-an-ip", "999.1", "2001:db8::1"], {}) == []
