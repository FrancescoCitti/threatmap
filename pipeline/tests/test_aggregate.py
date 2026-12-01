from aggregate import compute_stats


def event(country_code, country_name, family=None, type_="scanner"):
    e = {"type": type_, "source": {"country_code": country_code, "country_name": country_name}}
    if family is not None:
        e["malware_family"] = family
    return e


def test_empty_input():
    stats = compute_stats([], "T")
    assert stats["generated_at"] == "T"
    assert stats["window_hours"] == 24
    assert stats["total_events"] == 0
    assert stats["active_c2_count"] == 0
    assert stats["top_source_countries"] == []
    assert stats["top_malware_families"] == []
    assert stats["events_by_hour"] == []


def test_counts_events_and_c2():
    events = [event("US", "United States", type_="c2"), event("US", "United States"),
              event("DE", "Germany", type_="c2")]
    stats = compute_stats(events, "T")
    assert stats["total_events"] == 3
    assert stats["active_c2_count"] == 2


def test_top_countries_sorted_with_names():
    events = [event("US", "United States")] * 3 + [event("DE", "Germany")] * 2 + [event("FR", "France")]
    top = compute_stats(events, "T")["top_source_countries"]
    assert top == [
        {"code": "US", "name": "United States", "count": 3},
        {"code": "DE", "name": "Germany", "count": 2},
        {"code": "FR", "name": "France", "count": 1},
    ]


def test_top_lists_are_capped_at_ten():
    events = [event(f"C{i}", f"Country {i}", family=f"Fam{i}") for i in range(15)]
    stats = compute_stats(events, "T")
    assert len(stats["top_source_countries"]) == 10
    assert len(stats["top_malware_families"]) == 10


def test_unknown_and_missing_families_are_not_counted():
    events = [event("US", "x", family="Emotet"), event("US", "x", family="Emotet"),
              event("US", "x", family="Unknown"), event("US", "x")]
    assert compute_stats(events, "T")["top_malware_families"] == [{"name": "Emotet", "count": 2}]
