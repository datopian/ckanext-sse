"""File history of a resource, read from the dataset's activity snapshots."""

import pytest

from ckan.tests import factories, helpers

from ckanext.sse import action as sse_action
from ckanext.sse import file_history
from ckanext.sse import upload_security as us
from ckanext.sse.utils import update_resource_extra

pytestmark = [
    pytest.mark.ckan_config("ckan.plugins", "activity datastore sse"),
    pytest.mark.ckan_config("ckan.datastore.sqlsearch.enabled", "true"),
    pytest.mark.usefixtures("sse_tables", "clean_index", "with_plugins", "no_schema"),
]


@pytest.fixture
def no_schema(monkeypatch):
    monkeypatch.setattr(sse_action, "_get_dataset_schema_frequency_options", lambda: [])


def replace(user, resource_id, filename, sha256=None):
    """Save a new file on the resource. The stash marks the save as an upload,
    as the upload hook does; without it the stored checksum is kept."""
    data = {"id": resource_id, "url": filename, "url_type": "upload"}
    context = {"user": user["name"]}
    if sha256 is not None:
        data["sha256"] = sha256
        context[us._STASH_KEY] = sha256
    helpers.call_action("resource_patch", context, **data)


def test_each_file_is_listed_once_newest_first_with_its_checksum():
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload",
        sha256="aaa", user=user,
    )
    replace(user, resource["id"], "data-20261106-111618.csv", "bbb")
    helpers.call_action(
        "resource_patch", {"user": user["name"]}, id=resource["id"], name="renamed")

    history = file_history.resource_file_history(dataset["id"], resource["id"])

    assert [(f["filename"], f["sha256"], f["current"]) for f in history] == [
        ("data-20261106-111618.csv", "bbb", True),
        ("data.csv", "aaa", False),
    ]
    assert history[0]["uploaded_by"] == user["name"]
    assert history[0]["url"].endswith("/download/data-20261106-111618.csv")
    assert history[1]["url"].endswith("/download/data.csv?file=data.csv")
    assert history[1]["uploaded_at"] < history[0]["uploaded_at"]


def test_versions_sharing_one_url_are_told_apart_by_stored_filename():
    # s3filestore keeps the url when a replacement reuses the name and stores
    # the new file under a timestamped one, named by stored_filename.
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload",
        sha256="aaa", user=user,
    )
    helpers.call_action(
        "resource_patch", {"user": user["name"], us._STASH_KEY: "bbb"},
        id=resource["id"], sha256="bbb",
        stored_filename="data-20261214-101500.csv")

    history = file_history.resource_file_history(dataset["id"], resource["id"])

    assert [(f["filename"], f["sha256"], f["current"]) for f in history] == [
        ("data-20261214-101500.csv", "bbb", True),
        ("data.csv", "aaa", False),
    ]
    # The current file uses the resource link; the earlier one asks for its file.
    assert history[0]["url"].endswith("/download/data.csv")
    assert history[1]["url"].endswith("/download/data.csv?file=data.csv")


def test_current_file_is_named_like_its_link_and_earlier_ones_apart(monkeypatch):
    import datetime
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload", user=user)
    helpers.call_action(
        "resource_patch", {"user": user["name"], us._STASH_KEY: "bbb"},
        id=resource["id"], sha256="bbb", stored_filename="data-20261214-101500.csv")
    uploaded = datetime.datetime(2026, 12, 11, 16, 41, 2, tzinfo=datetime.timezone.utc)

    class S3:
        def head_object(self, Bucket, Key):
            assert Key.endswith("/data.csv")
            return {"LastModified": uploaded}

    monkeypatch.setattr(us, "_s3", S3)
    monkeypatch.setattr(us, "_bucket", lambda: "bucket")

    history = file_history.resource_file_history(dataset["id"], resource["id"])

    assert [f["name"] for f in history] == ["data.csv", "data-20261211-164102.csv"]


def test_same_second_replacement_does_not_share_the_earlier_files_name(monkeypatch):
    import datetime
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload", user=user)
    for sha, stored in (("bbb", "data-20261211-164102.csv"), ("ccc", "data-20261211-164102-2.csv")):
        helpers.call_action(
            "resource_patch", {"user": user["name"], us._STASH_KEY: sha},
            id=resource["id"], sha256=sha, stored_filename=stored)
    uploaded = datetime.datetime(2026, 12, 11, 16, 41, 2, tzinfo=datetime.timezone.utc)

    class S3:
        def head_object(self, Bucket, Key):
            return {"LastModified": uploaded}

    monkeypatch.setattr(us, "_s3", S3)
    monkeypatch.setattr(us, "_bucket", lambda: "bucket")

    names = [f["name"] for f in file_history.resource_file_history(dataset["id"], resource["id"])]

    assert names == ["data.csv", "data-20261211-164102.csv", "data-20261211-164102-1.csv"]


def test_a_checksum_written_after_the_save_reaches_the_history():
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload",
        sha256="aaa", user=user,
    )
    # A direct upload is saved with its checksum pending...
    replace(user, resource["id"], "new.csv", "")
    assert file_history.resource_file_history(dataset["id"], resource["id"])[0]["sha256"] == ""

    # ...and the scan job writes it later, outside any action.
    update_resource_extra(resource["id"], "sha256", "ccc")
    file_history.record_checksum_activity(dataset["id"])

    newest = file_history.resource_file_history(dataset["id"], resource["id"])[0]
    assert (newest["filename"], newest["sha256"]) == ("new.csv", "ccc")


def test_private_datasets_get_no_extra_activity():
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    org = factories.Organization()
    dataset = factories.Dataset(owner_org=org["id"], private=True)
    assert file_history.record_checksum_activity(dataset["id"]) is None


def test_a_stale_save_does_not_undo_the_checksum_written_by_the_scan():
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload",
        sha256="aaa", user=user,
    )
    replace(user, resource["id"], "new.csv", "")
    # DataPusher reads the resource while the checksum is still pending...
    stale = helpers.call_action("resource_show", id=resource["id"])
    # ...the scan job (another worker) records the verdict and checksum...
    update_resource_extra(resource["id"], "sha256", "ccc")
    update_resource_extra(resource["id"], "scan_status", "clean")
    # ...and DataPusher writes its copy back.
    stale.update(scan_status="pending", datastore_active=True)
    helpers.call_action("resource_update", {"user": user["name"]}, **stale)

    saved = helpers.call_action("resource_show", id=resource["id"])
    assert (saved["sha256"], saved["scan_status"]) == ("ccc", "clean")
    assert saved["datastore_active"] is True


def test_an_earlier_file_with_another_name_keeps_its_name(monkeypatch):
    user = factories.Sysadmin(password="Tr0mb0ne-Yak!79-quartz")
    dataset = factories.Dataset(user=user)
    resource = factories.Resource(
        package_id=dataset["id"], url="data.csv", url_type="upload", user=user)
    helpers.call_action(
        "resource_patch", {"user": user["name"], us._STASH_KEY: "bbb"},
        id=resource["id"], url="routes.zip", sha256="bbb")

    def no_s3():
        raise AssertionError("no lookup needed")

    monkeypatch.setattr(us, "_s3", no_s3)

    history = file_history.resource_file_history(dataset["id"], resource["id"])

    assert [f["name"] for f in history] == ["routes.zip", "data.csv"]
