"""update_resource_extras: several extras in one locked write."""

import pytest

from ckan import model
from ckan.tests import factories

from ckanext.sse import action as sse_action
from ckanext.sse.utils import update_resource_extras

pytestmark = [
    pytest.mark.ckan_config("ckan.plugins", "activity datastore sse"),
    pytest.mark.usefixtures("sse_tables", "clean_index", "with_plugins", "no_schema"),
]


@pytest.fixture
def no_schema(monkeypatch):
    monkeypatch.setattr(sse_action, "_get_dataset_schema_frequency_options", lambda: [])


def test_fields_are_merged_into_the_existing_extras():
    resource = factories.Resource(url="data.csv", url_type="upload", sha256="aaa",
                                  scan_status="pending")
    assert update_resource_extras(resource["id"], {"scan_status": "clean", "scanned_at": "now"})
    extras = model.Resource.get(resource["id"]).extras
    assert extras["sha256"] == "aaa"
    assert extras["scan_status"] == "clean" and extras["scanned_at"] == "now"


def test_nothing_is_written_when_the_check_fails():
    resource = factories.Resource(url="data.csv", url_type="upload", scan_status="pending")
    seen = []

    def check(row):
        seen.append(row.url)
        return False

    assert update_resource_extras(resource["id"], {"scan_status": "clean"}, only_if=check) is False
    assert seen == ["data.csv"]
    assert model.Resource.get(resource["id"]).extras["scan_status"] == "pending"


def test_unknown_resource_writes_nothing():
    assert update_resource_extras("no-such-resource", {"scan_status": "clean"}) is False


def test_a_failed_reindex_still_reports_the_write(monkeypatch):
    from ckan.lib import search

    resource = factories.Resource(url="data.csv", url_type="upload", scan_status="pending")

    def broken(self, pkg_dict):
        raise search.SearchIndexError("solr is down")

    monkeypatch.setattr(search.PackageSearchIndex, "index_package", broken)
    assert update_resource_extras(resource["id"], {"scan_status": "infected"})
    model.Session.expire_all()
    assert model.Resource.get(resource["id"]).extras["scan_status"] == "infected"
