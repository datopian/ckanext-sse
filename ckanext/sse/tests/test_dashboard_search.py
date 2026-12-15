"""Dashboard search filters: config rules, copied values and suggestions."""

import pytest
from sqlalchemy import text

from ckan import logic
from ckan.tests import factories, helpers

from ckanext.sse import action as sse_action
from ckanext.sse import search_values

pytestmark = [
    pytest.mark.ckan_config("ckan.plugins", "activity datastore sse"),
    pytest.mark.usefixtures("sse_tables", "clean_index", "with_plugins", "no_schema", "search_tables", "jobs_inline"),
]

PASSWORD = "Tr0mb0ne-Yak!79-quartz"


@pytest.fixture
def no_schema(monkeypatch):
    monkeypatch.setattr(sse_action, "_get_dataset_schema_frequency_options", lambda: [])


@pytest.fixture
def search_tables():
    with search_values._engine().begin() as conn:
        search_values.ensure_schema()
        conn.execute(text("TRUNCATE sse_search.value, sse_search.source"))


@pytest.fixture
def jobs_inline(monkeypatch):
    """Queued refreshes run straight away, and are recorded."""
    queued = []

    def enqueue(fn, args=None, **kwargs):
        queued.append(tuple(args))
        fn(*args)

    monkeypatch.setattr(search_values.tk, "enqueue_job", enqueue)
    return queued


def call(name, user=None, **data):
    context = {"ignore_auth": False, "user": user["name"] if user else ""}
    return helpers.call_action(name, context, **data)


ADDRESSES = [
    "1 SEAFORTH ROAD, ABERDEEN, AB1 1PB",
    "2 SEAFORTH ROAD, ABERDEEN, AB1 1PB",
    "FLAT 3, 70 SEAFORTH ROAD, ABERDEEN, AB1 1PD",
    "CROMBIE HOUSE, GRANDHOLM CRES, ABERDEEN, AB10",
    "100% RENEWABLE COTTAGE, OBAN, PA34 4AA",
    "UNDER_SCORE LANE, OBAN, PA34 4AB",
]


def resource(owner=None, private=False, addresses=ADDRESSES, copied=True):
    owner = owner or factories.Sysadmin(password=PASSWORD)
    dataset = factories.Dataset(user=owner, private=private,
                                owner_org=factories.Organization(user=owner)["id"])
    res = factories.Resource(package_id=dataset["id"], url="http://example.com/a.csv")
    helpers.call_action(
        "datastore_create",
        resource_id=res["id"],
        fields=[{"id": "Address", "type": "text"}, {"id": "Postcode", "type": "text"},
                {"id": "UPRN", "type": "numeric"}],
        records=[{"Address": a, "Postcode": a.rsplit(", ", 1)[1], "UPRN": i}
                 for i, a in enumerate(addresses)],
        force=True,
    )
    if copied:
        search_values.refresh(res["id"], "Address")
    return res["id"]


def search_config(resource_id, column="Address", layer=None):
    cells = [{"id": "kpi", "type": "kpi", "resource_id": resource_id, "label": "Homes",
              "query": {"measure": "UPRN", "aggregate": "COUNT"}, "style": {"kind": "number"},
              "filter_bindings": {"address": column}}]
    if layer:
        cells.append({"id": "map", "type": "map", "layers": [layer]})
    return {
        "schema_version": 1,
        "filters": [{"id": "address", "label": "Address", "type": "search"}],
        "rows": [{"id": "r1", "columns": len(cells), "cells": cells}],
    }


def sources(*pairs):
    return [{"resource_id": r, "column": c} for r, c in pairs]


# Config rules

def test_search_filter_needs_no_options():
    user = factories.User(password=PASSWORD)
    created = call("sse_dashboard_create", user, title="Homes", config=search_config(resource()))
    assert created["config"]["filters"][0]["type"] == "search"


def test_search_filter_with_options_is_refused():
    config = search_config(resource())
    config["filters"][0]["options"] = [{"id": "a", "label": "A", "value": "A"}]
    with pytest.raises(logic.ValidationError, match="search filters have no options"):
        call("sse_dashboard_create", factories.User(password=PASSWORD), title="Homes", config=config)


def test_search_filter_needs_a_text_column():
    with pytest.raises(logic.ValidationError, match="search filters need a text column"):
        call("sse_dashboard_create", factories.User(password=PASSWORD), title="Homes",
             config=search_config(resource(), column="UPRN"))


def test_search_filter_cannot_bind_a_geojson_layer():
    owner = factories.Sysadmin(password=PASSWORD)
    dataset = factories.Dataset(user=owner, owner_org=factories.Organization(user=owner)["id"])
    geojson = factories.Resource(package_id=dataset["id"], url="http://example.com/a.geojson", format="GeoJSON")
    layer = {"id": "zones", "kind": "geojson", "resource_id": geojson["id"],
             "filter_bindings": {"address": "name"}}
    with pytest.raises(logic.ValidationError, match="search filters need a column in the DataStore"):
        call("sse_dashboard_create", factories.User(password=PASSWORD), title="Homes",
             config=search_config(resource(owner), layer=layer))


def test_search_binding_that_is_not_a_name_is_refused():
    config = search_config(resource())
    config["rows"][0]["cells"][0]["filter_bindings"]["address"] = []
    with pytest.raises(logic.ValidationError, match="must be a column name"):
        call("sse_dashboard_create", factories.User(password=PASSWORD), title="Homes", config=config)


def test_linked_sources_cover_charts_figures_and_data_layers():
    config = search_config("res-a", layer={"id": "pts", "kind": "points", "resource_id": "res-b",
                                           "lat": "lat", "lon": "lon",
                                           "filter_bindings": {"address": "addr"}})
    assert search_values.linked_sources(config) == {"address": {("res-a", "Address"), ("res-b", "addr")}}


# Copies

def test_saving_a_dashboard_copies_the_linked_columns(jobs_inline):
    rid = resource(copied=False)
    call("sse_dashboard_create", factories.User(password=PASSWORD), title="Homes", config=search_config(rid))

    assert jobs_inline == [(rid, "Address")]
    with search_values._engine().begin() as conn:
        values = {r[0] for r in conn.execute(text(
            "SELECT value FROM sse_search.value WHERE resource_id = :r"), {"r": rid})}
    assert values == set(ADDRESSES)


def test_reload_is_noticed_and_old_copy_answers_meanwhile(jobs_inline, monkeypatch):
    rid = resource()
    user = factories.User(password=PASSWORD)
    call("sse_dashboard_create", user, title="Homes", config=search_config(rid))
    jobs_inline.clear()

    # DataPusher+ reloads the table with new data; the refresh is held back.
    helpers.call_action("datastore_delete", resource_id=rid, force=True)
    helpers.call_action("datastore_create", resource_id=rid, force=True,
                        fields=[{"id": "Address", "type": "text"}],
                        records=[{"Address": "9 NEW STREET, PERTH, PH1 1AA"}])
    monkeypatch.setattr(search_values.tk, "enqueue_job", lambda fn, args=None, **kw: jobs_inline.append(tuple(args)))

    result = call("sse_dashboard_search_suggest", user, q="seaforth", sources=sources((rid, "Address")))
    assert jobs_inline == [(rid, "Address")]
    assert "1 SEAFORTH ROAD, ABERDEEN, AB1 1PB" in result["values"]

    search_values.refresh(rid, "Address")
    assert call("sse_dashboard_search_suggest", user, q="new street", sources=sources((rid, "Address")))["values"] == [
        "9 NEW STREET, PERTH, PH1 1AA"]


# Suggestions

def test_suggestions_never_read_the_table_before_a_copy(monkeypatch):
    queued = []
    monkeypatch.setattr(search_values.tk, "enqueue_job", lambda fn, args=None, **kw: queued.append(tuple(args)))
    user = factories.User(password=PASSWORD)
    rid, ready = resource(copied=False), resource(addresses=["9 GRANDHOLM DRIVE, DYCE, AB21 7AA"])
    linked = sources((rid, "Address"), (ready, "Address"))

    result = call("sse_dashboard_search_suggest", user, q="grandholm", sources=linked)
    assert result == {"values": ["9 GRANDHOLM DRIVE, DYCE, AB21 7AA"], "preparing": True}
    assert queued == [(rid, "Address")]
    assert call("sse_dashboard_search_suggest", user, q="", sources=linked)["preparing"] is True

    search_values.refresh(rid, "Address")
    result = call("sse_dashboard_search_suggest", user, q="grandholm", sources=linked)
    assert result["preparing"] is False
    assert sorted(result["values"]) == ["9 GRANDHOLM DRIVE, DYCE, AB21 7AA", "CROMBIE HOUSE, GRANDHOLM CRES, ABERDEEN, AB10"]


def test_suggestions_merge_columns_and_put_starts_first():
    a, b = resource(), resource(addresses=["SEAFORTH COURT, ELGIN, IV30 1AA", "1 SEAFORTH ROAD, ABERDEEN, AB1 1PB"])
    result = call("sse_dashboard_search_suggest", factories.User(password=PASSWORD),
                  q="seaforth", sources=sources((a, "Address"), (b, "Address")))
    assert result["values"][0] == "SEAFORTH COURT, ELGIN, IV30 1AA"
    assert sorted(result["values"]) == sorted([
        "SEAFORTH COURT, ELGIN, IV30 1AA",
        "1 SEAFORTH ROAD, ABERDEEN, AB1 1PB",
        "2 SEAFORTH ROAD, ABERDEEN, AB1 1PB",
        "FLAT 3, 70 SEAFORTH ROAD, ABERDEEN, AB1 1PD",
    ])


def test_suggestions_take_percent_and_underscore_literally():
    rid = resource()
    user = factories.User(password=PASSWORD)
    assert call("sse_dashboard_search_suggest", user, q="100%", sources=sources((rid, "Address")))["values"] == [
        "100% RENEWABLE COTTAGE, OBAN, PA34 4AA"]
    assert call("sse_dashboard_search_suggest", user, q="r_sc", sources=sources((rid, "Address")))["values"] == [
        "UNDER_SCORE LANE, OBAN, PA34 4AB"]


def test_short_text_returns_nothing():
    rid = resource()
    assert call("sse_dashboard_search_suggest", factories.User(password=PASSWORD),
                q="se", sources=sources((rid, "Address")))["values"] == []


def test_empty_text_returns_first_values():
    rid = resource()
    result = call("sse_dashboard_search_suggest", factories.User(password=PASSWORD),
                  q="", sources=sources((rid, "Address")))
    assert result == {"values": sorted(ADDRESSES), "preparing": False}


def test_suggestions_skip_private_data_and_non_text_columns(jobs_inline):
    owner = factories.Sysadmin(password=PASSWORD)
    private = resource(owner, private=True)
    public = resource(owner)
    result = call("sse_dashboard_search_suggest", factories.User(password=PASSWORD),
                  q="pa34", sources=sources((private, "Address"), (public, "UPRN"), (public, "Nope")))
    assert result["values"] == []
    assert jobs_inline == []


def test_suggestions_need_signing_in():
    with pytest.raises(logic.NotAuthorized):
        call("sse_dashboard_search_suggest", None, q="seaforth", sources=sources((resource(), "Address")))


# Resource and dataset changes

def _copied(rid):
    with search_values._engine().begin() as conn:
        return {r[0] for r in conn.execute(text(
            "SELECT value FROM sse_search.value WHERE resource_id = :r"), {"r": rid})}


def test_updating_a_resource_refreshes_its_copies(jobs_inline):
    rid = resource()
    jobs_inline.clear()
    helpers.call_action("datastore_delete", resource_id=rid, force=True)
    helpers.call_action("datastore_create", resource_id=rid, force=True,
                        fields=[{"id": "Address", "type": "text"}],
                        records=[{"Address": "9 NEW STREET, PERTH, PH1 1AA"}])

    helpers.call_action("resource_patch", id=rid, description="New file")

    assert (rid, "Address") in jobs_inline
    assert _copied(rid) == {"9 NEW STREET, PERTH, PH1 1AA"}


def test_a_metadata_edit_keeps_the_copy(jobs_inline):
    rid = resource()
    with search_values._engine().begin() as conn:
        before = conn.execute(text(
            "SELECT refreshed_at FROM sse_search.source WHERE resource_id = :r"), {"r": rid}).scalar()

    helpers.call_action("resource_patch", id=rid, description="Same data")

    with search_values._engine().begin() as conn:
        after = conn.execute(text(
            "SELECT refreshed_at, queued_at FROM sse_search.source WHERE resource_id = :r"), {"r": rid}).fetchone()
    assert after == (before, None)


def test_deleting_a_resource_removes_its_copies():
    rid = resource()
    helpers.call_action("resource_delete", id=rid)
    assert _copied(rid) == set()


def test_making_a_dataset_private_removes_its_copies():
    rid = resource()
    package_id = helpers.call_action("resource_show", id=rid)["package_id"]
    helpers.call_action("package_patch", id=package_id, private=True)
    assert _copied(rid) == set()


def test_untouched_resources_do_not_queue_anything(jobs_inline):
    rid = resource(copied=False)
    helpers.call_action("resource_patch", id=rid, description="No dashboard uses this")
    assert jobs_inline == []


def test_a_refresh_queued_before_the_data_went_private_copies_nothing():
    rid = resource(copied=False)
    package_id = helpers.call_action("resource_show", id=rid)["package_id"]
    helpers.call_action("package_patch", id=package_id, private=True)

    search_values.refresh(rid, "Address")
    assert _copied(rid) == set()


def test_a_column_name_with_a_colon_is_copied():
    owner = factories.Sysadmin(password=PASSWORD)
    dataset = factories.Dataset(user=owner, owner_org=factories.Organization(user=owner)["id"])
    rid = factories.Resource(package_id=dataset["id"], url="http://example.com/a.csv")["id"]
    helpers.call_action("datastore_create", resource_id=rid, force=True,
                        fields=[{"id": ":Address", "type": "text"}],
                        records=[{":Address": "1 SEAFORTH ROAD, ABERDEEN, AB1 1PB"}])

    search_values.refresh(rid, ":Address")
    assert call("sse_dashboard_search_suggest", factories.User(password=PASSWORD), q="seaforth",
                sources=sources((rid, ":Address")))["values"] == ["1 SEAFORTH ROAD, ABERDEEN, AB1 1PB"]


def test_a_refresh_that_cannot_be_queued_is_queued_again_later(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("Redis is down")

    monkeypatch.setattr(search_values.tk, "enqueue_job", broken)
    rid = resource(copied=False)
    user = factories.User(password=PASSWORD)
    result = call("sse_dashboard_search_suggest", user, q="seaforth", sources=sources((rid, "Address")))
    assert result == {"values": [], "preparing": True}

    queued = []
    monkeypatch.setattr(search_values.tk, "enqueue_job", lambda fn, args=None, **kw: queued.append(tuple(args)))
    call("sse_dashboard_search_suggest", user, q="seaforth", sources=sources((rid, "Address")))
    assert queued == [(rid, "Address")]
