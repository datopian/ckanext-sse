"""Background malware scanning for API uploads (SI-3).

Scanning inside the request ties the response to clamd: a large archive can
take minutes, past the CDN's 100s origin timeout, so the client sees a 502 even
though the upload succeeded, or clamd's own timeout rejects the file outright.

Uploads through the resource actions of the API are therefore stored first and
scanned by a background job; the resource carries ``scan_status`` (``pending``,
``clean``, ``infected``) so publishers can see the result. Everything else --
the web form, ``package_create``/``package_update`` with inline uploads --
keeps the synchronous ckanext-clamav scan before storage.

On detection the job deletes the stored object and any datastore table built
from it, marks the resource, and alerts; follow-up with the publisher is
manual. Between upload and verdict the new file is served unscanned.

Files sent straight to the bucket (ckanext-s3filestore-with-ui) never pass
through CKAN, so neither scan can see them as an upload. That plugin leaves a
note in the action context (``DIRECT_KEY``); such files are always scanned by
the background job, whatever the request path, because there is no request body
to scan synchronously. The job streams the object from the bucket to clamd and
records its SHA-256 on the way, since nothing hashed it at upload time.
"""

import datetime
import hashlib
import logging
import os

import ckan.model as model
import ckan.plugins as plugins
import ckan.plugins.toolkit as toolkit

from . import upload_security as us
from .utils import update_resource_extra, update_resource_extras

log = logging.getLogger(__name__)

STATUS_FIELD = "scan_status"
SCANNED_AT_FIELD = "scanned_at"
SIGNATURE_FIELD = "scan_signature"

DIRECT_KEY = us.DIRECT_KEY
# ckanext-s3filestore-with-ui's marker on a resource dict adopting a direct upload.
ADOPTED_KEY = "__s3filestore_adopted"

DEFAULT_ASYNC_ACTIONS = "resource_create resource_update resource_patch"
DEFAULT_TIMEOUT = 900


def _async_actions():
    raw = toolkit.config.get(
        "ckanext.sse.upload_scan.async_actions", DEFAULT_ASYNC_ACTIONS)
    return {a for a in raw.replace(",", " ").split() if a}


def _timeout():
    return toolkit.asint(
        toolkit.config.get("ckanext.sse.upload_scan.timeout", DEFAULT_TIMEOUT))


def deferred(context=None):
    """Whether the current request's upload is scanned in the background."""
    if context and context.get(DIRECT_KEY):
        return True
    from flask import has_request_context, request
    if not has_request_context():
        return False
    parts = request.path.strip("/").split("/")
    # /api/action/<name> and /api/<version>/action/<name>
    if len(parts) < 3 or parts[0] != "api" or parts[-2] != "action":
        return False
    return parts[-1] in _async_actions()


class UploadScanPlugin(plugins.SingletonPlugin):
    """Takes ckanext-clamav's place in ``ckan.plugins``: it must come before
    s3filestore so the synchronous scan still runs before storage."""

    plugins.implements(plugins.IUploader, inherit=True)

    def get_resource_uploader(self, data_dict):
        if not data_dict.get("upload") or isinstance(data_dict["upload"], str):
            # package_update asks for an uploader for every resource it saves,
            # also when called directly (scripts, whole-dataset saves) where
            # no resource hook runs. A resource without a new file keeps its
            # stored scan result there too.
            if not _adopted_direct_upload(data_dict):
                _keep_stored_fields(data_dict)
            return None
        if deferred():
            return None
        from ckanext.clamav.utils import scan_file_for_viruses
        scan_file_for_viruses(data_dict)
        return None


# -- hooks ----------------------------------------------------------------------

def before_change(context, resource):
    """Set the scan fields of a new upload in the dict being saved.

    Runs after ``upload_security``'s before-hook, whose stash marks an upload
    (or after s3filestore's, for a file that went straight to the bucket).
    A synchronous scan that fails aborts the save, so ``clean`` is only ever
    stored for a file that passed.

    A save without a new file keeps the stored scan result and checksum,
    whatever the dict says: the scan job writes them straight to the row, and a
    client that read the resource before that (DataPusher, from another worker)
    would otherwise write its stale copy back.
    """
    if not (context.get(us._STASH_KEY) or context.get(DIRECT_KEY)):
        _keep_stored_fields(resource)
        return
    resource.pop(SIGNATURE_FIELD, None)
    if deferred(context):
        resource[STATUS_FIELD] = "pending"
        resource.pop(SCANNED_AT_FIELD, None)
    else:
        resource[STATUS_FIELD] = "clean"
        resource[SCANNED_AT_FIELD] = _now()


_PROTECTED_FIELDS = (STATUS_FIELD, SCANNED_AT_FIELD, SIGNATURE_FIELD, us.CHECKSUM_FIELD)


def _adopted_direct_upload(resource):
    """Whether s3filestore marked this dict as bringing a file sent straight to
    the bucket. Its marker is a Python object, which no API client can send."""
    marker = resource.get(ADOPTED_KEY)
    return marker is not None and not isinstance(
        marker, (str, bytes, int, float, bool, list, dict))


def _stored_resource(resource_id):
    """The saved row, locked until this save commits: a scan job finishing
    meanwhile waits and writes its verdict after the save, not under it.

    The dataset row is locked first, the order resource_create/update and
    s3filestore use, so concurrent saves cannot deadlock."""
    if not resource_id:
        return None
    row = model.Resource.get(resource_id)
    if row is None:
        return None
    (model.Session.query(model.Package.id)
     .filter(model.Package.id == row.package_id)
     .with_for_update().first())
    return (model.Session.query(model.Resource)
            .filter(model.Resource.id == resource_id)
            .with_for_update()
            .populate_existing()
            .one_or_none())


def _same_file(resource, stored):
    """Whether the dict still points at the stored file (dicts carry the full
    download URL, the row only the filename)."""
    return (stored.url_type == "upload"
            and resource.get("url_type", stored.url_type) == "upload"
            and os.path.basename(resource.get("url") or "") == os.path.basename(stored.url or ""))


def _keep_stored_fields(resource):
    stored = _stored_resource(resource.get("id"))
    if stored is None:
        return
    extras = dict(stored.extras or {}) if _same_file(resource, stored) else {}
    for field in _PROTECTED_FIELDS:
        if field in extras:
            resource[field] = extras[field]
        else:
            resource.pop(field, None)


def after_change(context, resource):
    """Queue a scan for an upload the request stored without scanning.

    Must run before ``upload_security.after_change``, which consumes the stash
    that tells us a file was uploaded.
    """
    digest = context.get(us._STASH_KEY)
    direct = context.get(DIRECT_KEY)
    rid = resource.get("id")
    if not (rid and (digest or direct) and deferred(context)):
        return
    # A direct upload has no digest yet; its ETag tells the job which bytes
    # it was queued for.
    args = [rid, None, direct.get("etag")] if direct else [rid, digest]
    from rq import Retry
    toolkit.enqueue_job(
        scan_resource, args,
        title="Malware scan of resource {}".format(rid),
        rq_kwargs={"timeout": _timeout() + 60, "retry": Retry(max=2)},
    )


# -- job ------------------------------------------------------------------------

class _HashingReader:
    """Hashes what clamd reads, so the verdict is tied to the exact bytes."""

    def __init__(self, body):
        self._body = body
        self.sha256 = hashlib.sha256()

    def read(self, size=-1):
        chunk = self._body.read(size)
        self.sha256.update(chunk)
        return chunk


def _clamd():
    from ckanext.clamav.adapters import CustomClamdNetworkSocket
    from clamd import ClamdUnixSocket
    cfg = toolkit.config
    if cfg.get("ckanext.clamav.socket_type", "unix") == "tcp":
        return CustomClamdNetworkSocket(
            cfg.get("ckanext.clamav.tcp.host"),
            toolkit.asint(cfg.get("ckanext.clamav.tcp.port")),
            _timeout(),
        )
    return ClamdUnixSocket(
        cfg.get("ckanext.clamav.socket_path", "/var/run/clamav/clamd.ctl"),
        _timeout(),
    )


def scan_resource(resource_id, sha256, etag=None):
    """Scan the stored file of ``resource_id``.

    ``sha256`` identifies an upload that went through CKAN. A direct upload
    has none, so ``etag`` identifies it instead and the digest is recorded
    after the scan.
    """
    res = model.Resource.get(resource_id)
    if not res or res.state != "active":
        return "gone"
    if etag is None and us._stored_hash(res) != sha256:
        # A newer upload replaced this file and queued its own scan.
        return "superseded"

    s3 = us._s3()
    key = us._object_key(s3, res)
    if not key:
        _audit("missing_object", "Uploaded file to scan is not in storage", res)
        return "missing"

    obj = s3.get_object(Bucket=us._bucket(), Key=key)
    if etag is not None and obj.get("ETag") != etag:
        return "superseded"
    reader = _HashingReader(obj["Body"])
    result = _clamd().instream(reader)
    status, signature = (result or {}).get("stream", ("ERROR", "no response"))

    if etag is None:
        changed = reader.sha256.hexdigest() != sha256
    else:
        changed = s3.head_object(Bucket=us._bucket(), Key=key).get("ETag") != etag
    if changed:
        # The object changed under us; its own job decides.
        return "superseded"

    if status == "OK":
        fields = {STATUS_FIELD: "clean", SCANNED_AT_FIELD: _now()}
        if etag is not None:
            fields[us.CHECKSUM_FIELD] = reader.sha256.hexdigest()
        if not update_resource_extras(resource_id, fields, only_if=_still_current(key)):
            # Replaced while it was scanned; the new file's own job decides.
            return "superseded"
        if etag is not None:
            # The save recorded this file with its checksum pending; put the
            # checksum in the dataset history too.
            try:
                from .file_history import record_checksum_activity
                record_checksum_activity(res.package_id)
            except Exception:
                log.exception("Could not record the checksum activity for %s", resource_id)
        return "clean"
    if status == "FOUND":
        _quarantine(s3, key, res, signature)
        return "infected"
    # Let RQ retry; clamd errors are transient (restart, overload).
    raise RuntimeError("clamd returned {}: {}".format(status, signature))


def _still_current(key):
    """Check for update_resource_extras: the row still names the scanned file."""
    return lambda row: us._current_key(row) == key


def _quarantine(s3, key, res, signature):
    s3.delete_object(Bucket=us._bucket(), Key=key)
    # A file replaced while it was scanned is deleted too, but the verdict and
    # the DataStore belong to the resource's newer file.
    current = update_resource_extras(res.id, {
        STATUS_FIELD: "infected",
        SIGNATURE_FIELD: signature,
        SCANNED_AT_FIELD: _now(),
    }, only_if=_still_current(key))
    if current and toolkit.asbool((res.extras or {}).get("datastore_active")):
        try:
            toolkit.get_action("datastore_delete")(
                {"ignore_auth": True}, {"resource_id": res.id, "force": True})
        except toolkit.ObjectNotFound:
            pass
    _audit("infected", "Malware found in uploaded file; object deleted", res,
           signature=signature, key=key, replaced=not current)
    _notify(
        "🚨 Malware found in an upload, file deleted\n"
        "Dataset: {}\nResource: {} ({})\nSignature: {}".format(
            res.package_id, res.name or "", res.id, signature))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _audit(status, message, res, **extra):
    from .audit import emit_audit_log
    emit_audit_log("malware_scan", status, message,
                   resource_id=res.id, package_id=res.package_id, **extra)


def _notify(text):
    url = (toolkit.config.get("ckanext.sse.upload_scan.gchat_webhook")
           or toolkit.config.get("ckanext.sse.checksum.gchat_webhook"))
    if not url or not url.lower().startswith("https://"):
        return
    try:
        import requests
        requests.post(url, json={"text": text}, timeout=15).raise_for_status()
    except Exception:
        log.exception("Failed to post malware-scan alert to Google Chat")
