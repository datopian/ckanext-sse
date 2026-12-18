from __future__ import unicode_literals
import json
import time
import uuid
import datetime
from sqlalchemy import or_
from ckan.common import _, asbool
from ckan.plugins import toolkit as tk
import ckan.lib.uploader as uploader
from ckanext.scheming.helpers import (
    scheming_field_choices,
    scheming_get_dataset_schema,
    scheming_field_by_name,
)
from sqlalchemy import func
from ckanext.sse.password_policy import generate_password
from .model import PackageAccessRequest, FormResponse
from .audit import emit_access_request
from . import data_access
from .schemas import package_request_access_schema, data_reuse_schema
import os
from ckanext.sse.logic import (
    is_user_id_present_in_the_dict_list,
    reuse_email_notification,
)

from logging import getLogger
import ckan
import ckan.logic
import ckan.lib.navl.dictization_functions as dictization_functions
import ckan.logic as logic
from .logic import (
    mail_allowed_user,
    send_request_mail_to_org_admins,
    mail_rejected_user,
)
from .schemas import package_request_access_schema
import ckan.model as model
import ckanext.activity.helpers as helpers

DataError = dictization_functions.DataError
unflatten = dictization_functions.unflatten


log = getLogger(__name__)


NotFound = ckan.logic.NotFound
NotAuthorized = ckan.logic.NotAuthorized

generic_error_message = {
    "errors": {"auth": [_("Unable to authenticate user")]},
    "error_summary": {_("auth"): _("Unable to authenticate user")},
}


def _convert_dct_to_stringify_json(data_dict):
    for resource in data_dict.get("resources", []):
        if resource.get("schema"):
            if isinstance(resource.get("schema"), list) or isinstance(
                resource.get("schema"), dict
            ):
                resource["schema"] = json.dumps(resource["schema"])

    coverage = data_dict.get("coverage", False)
    if coverage:
        if isinstance(coverage, list) or isinstance(coverage, dict):
            data_dict["coverage"] = json.dumps(coverage)
    return data_dict


@tk.chained_action
def package_create(up_func, context, data_dict):
    data_dict = _convert_dct_to_stringify_json(data_dict)
    result = up_func(context, data_dict)
    return result


# Each scanned activity costs one activity_diff (~50 ms), and the old limit of
# 99999999 meant a user following a lot of data waited 20-45 s on dev (400-1200
# activities), past Vercel's function timeout. Newest activities come first, so
# a window of the latest ones is what the Activities tab actually needs.
DEFAULT_ACTIVITY_SCAN_LIMIT = 50
# Hard stop so a slow database can never push the response past the portal's
# function timeout; whatever was diffed by then is returned.
ACTIVITY_DIFF_TIME_BUDGET_SECONDS = 8


MAX_ACTIVITY_SCAN_LIMIT = 100


def _resource_activity_batch(context, offset, limit):
    """Scan one window of the user's dashboard activities.

    Returns ``(items, next_offset)``: the activities in the window that changed
    a resource (with their ``diff``), and where the next window starts, or
    None when the user has nothing older.
    """
    activities = tk.get_action("dashboard_activity_list")(
        context, {"limit": limit, "offset": offset})
    activity_diff_action = tk.get_action("activity_diff")
    response = []
    deadline = time.monotonic() + ACTIVITY_DIFF_TIME_BUDGET_SECONDS
    processed = 0
    for activity in activities:
        # At least one activity per call, so a retry always makes progress
        # instead of stopping at the same place forever.
        if processed and time.monotonic() > deadline:
            log.warning(
                "resource_activity batch hit its time budget; returning %s items "
                "from %s of %s activities", len(response), processed, len(activities))
            break
        processed += 1
        if not activity.get("data") or not activity.get("data").get("package"):
            continue
        try:
            diff = activity_diff_action(
                context,
                {
                    "id": activity.get("id"),
                    "object_type": next(iter(activity.get("data"))),
                },
            )
            activity["diff"] = [
                x
                for x in helpers.compare_pkg_dicts(
                    diff.get("activities")[0].get("data").get("package"),
                    diff.get("activities")[1].get("data").get("package"),
                    diff.get("activities")[0].get("id"),
                )
                if "resource" in x.get("type")
            ]
            if len(activity["diff"]):
                response.append(activity)
        except Exception as e:
            log.error(e)
    # A full window may have older activities behind it; a short one cannot.
    more = processed < len(activities) or len(activities) >= limit
    return response, (offset + processed) if more else None


@tk.side_effect_free
def resource_activity_list(context, data_dict):
    """First window only. Kept for callers that predate resource_activity_page."""
    limit = min(int(data_dict.get("limit") or DEFAULT_ACTIVITY_SCAN_LIMIT),
                MAX_ACTIVITY_SCAN_LIMIT)
    items, _next = _resource_activity_batch(context, 0, limit)
    return items


@tk.side_effect_free
def resource_activity_page(context, data_dict):
    """One window of resource changes in the user's followed data.

    :param offset: how many dashboard activities to skip (default 0).
    :param limit: how many to scan, at most 100 (default 50).
    :returns: ``{"items": [...], "next_offset": <int or None>}``; pass
        ``next_offset`` back as ``offset`` to load the next window.
    """
    limit = min(int(data_dict.get("limit") or DEFAULT_ACTIVITY_SCAN_LIMIT),
                MAX_ACTIVITY_SCAN_LIMIT)
    offset = max(int(data_dict.get("offset") or 0), 0)
    items, next_offset = _resource_activity_batch(context, offset, limit)
    return {"items": items, "next_offset": next_offset}


@tk.chained_action
def package_collaborator_create(up_func, context, data_dict):
    # Restricted data is only shared with approved organisations, however
    # access is granted (API, CKAN UI or approving a request).
    pkg_obj = ckan.model.Package.get(data_dict.get("id"))
    user_obj = ckan.model.User.get(data_dict.get("user_id"))
    if (pkg_obj is not None and user_obj is not None
            and data_access.is_restricted(pkg_obj)
            and data_access.approved_organisation(user_obj.email) is None):
        emit_access_request(
            "granted", "failure", package_id=pkg_obj.id, requester_id=user_obj.id,
            reason="user is not from an approved organisation",
        )
        raise tk.ValidationError({"user_id": [_(data_access.NOT_APPROVED_GRANT_MESSAGE)]})
    result = up_func(context, data_dict)
    if context.get("send_approval_email"):
        pkg = tk.get_action("package_show")(
            {"ignore_auth": True}, {"id": data_dict.get("id")}
        )

        org_id = pkg.get("organization").get("id")

        package_link = f"{os.environ.get('CKAN_FRONTEND_SITE_URL')}/{pkg.get('organization').get('name')}/{pkg.get('name')}"
        site_title = os.environ.get("CKAN_FRONTEND_SITE_TITLE")
        site_url = os.environ.get("CKAN_FRONTEND_SITE_URL")

        mail_allowed_user(
            data_dict.get("user_id"), pkg, org_id, package_link, site_title, site_url
        )

    return result


@tk.chained_action
def package_collaborator_delete(up_func, context, data_dict):
    result = up_func(context, data_dict)

    pkg = tk.get_action("package_show")(
        {"ignore_auth": True}, {"id": data_dict.get("id")}
    )

    user = tk.get_action("user_show")(
        {"ignore_auth": True, "keep_email": True}, {"id": data_dict.get("user_id")}
    )

    org_id = pkg.get("organization").get("id")

    package_link = f"{os.environ.get('CKAN_FRONTEND_SITE_URL')}/{pkg.get('organization').get('name')}/{pkg.get('name')}"
    site_title = os.environ.get("CKAN_FRONTEND_SITE_TITLE")
    site_url = os.environ.get("CKAN_FRONTEND_SITE_URL")

    email_notification_dict = {
        "user_id": data_dict.get("user_id"),
        "site_url": site_url,
        "site_title": site_title,
        "package_link": package_link,
        "user_name": user.get("full_name")
        or user.get("display_name")
        or user.get("name"),
        "user_email": user.get("email"),
        "package_name": pkg.get("name") or pkg.get("id"),
        "package_title": pkg.get("title") or pkg.get("name") or pkg.get("id"),
        "package_id": pkg.get("id"),
        "org_id": org_id,
    }

    mail_rejected_user(
        email_notification_dict, context.get("revoke_message", ""), "revoked"
    )

    return result


@tk.side_effect_free
def my_access_requests(context, data_dict):
    """List the signed-in user's own dataset access requests.

    Takes no user id on purpose: the owner is always the caller, so one user
    can never read another's requests. This is where a requester reads the
    admin's reason, which is no longer sent by email (SC-8 / AC-21).

    :returns: newest first; each item has id, status, created_at, decided_at,
        message, rejection_message (only for rejected or revoked), and the
        dataset and organisation names and titles.
    """
    tk.check_access("my_access_requests", context, data_dict)
    # CKAN lets an anonymous caller through an auth function that returns
    # success, so refuse here instead of returning an empty list.
    if tk.current_user.is_anonymous:
        raise tk.NotAuthorized

    requests = PackageAccessRequest.get_by_user(tk.current_user.id)
    requests.sort(key=lambda r: r.created_at or datetime.datetime.min, reverse=True)

    result = []
    for r in requests:
        decision = r.last_decision
        pkg = r.package
        org = r.organization
        result.append({
            "id": r.id,
            "status": r.status,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "decided_at": decision.created_at.isoformat()
            if decision and decision.created_at else None,
            "message": r.message,
            # The reason only means something once a decision was made.
            "rejection_message": r.rejection_message
            if r.status in ("rejected", "revoked") else None,
            "package_name": pkg.name if pkg else None,
            "package_title": (pkg.title or pkg.name) if pkg else None,
            "organization_name": org.name if org else None,
            "organization_title": (org.title or org.name) if org else None,
        })
    return result


@logic.validate(package_request_access_schema)
@tk.side_effect_free
def request_access_to_dataset(context, data_dict):
    if tk.current_user.is_anonymous:
        raise NotAuthorized
    user = tk.get_action("user_show")(
        {"ignore_auth": True, "keep_email": True}, {"id": tk.current_user.id}
    )

    already_have_access_error = {
        "success": False,
        "errors": {
            "validation": [_("You already have access to the dataset's resources")]
        },
    }

    if user.get("sysadmin") or any(
        (user.get("email") or "").lower().endswith("@" + domain)
        for domain in data_access.allowed_email_domains()
    ):
        return already_have_access_error

    pkg = None

    try:
        pkg = tk.get_action("package_show")(
            context, {"id": data_dict.get("package_id")}
        )
    except tk.ObjectNotFound:
        raise NotFound("Dataset not found")
    except Exception as e:
        log.error(e)
        return {
            "success": False,
            "errors": {"error": [_("Exception retrieving dataset to send mail")]},
            "error_summary": {
                _("error"): _("Exception retrieving dataset to send mail")
            },
        }

    if pkg.get("private"):
        return {
            "success": False,
            "errors": {"validation": [_("Dataset not found or private")]},
        }

    if data_access.is_restricted(pkg) and data_access.approved_organisation(user.get("email")) is None:
        emit_access_request(
            "created", "failure", package_id=pkg.get("id"), requester_id=user.get("id"),
            reason="user is not from an approved organisation",
        )
        return {
            "success": False,
            "errors": {"validation": [_(data_access.NOT_APPROVED_MESSAGE)]},
        }

    is_user_collaborator_already = is_user_id_present_in_the_dict_list(
        user.get("id"),
        tk.get_action("package_collaborator_list")(
            {"ignore_auth": True}, {"id": pkg.get("id")}
        ),
    )

    if is_user_collaborator_already:
        return already_have_access_error

    is_there_request_access_already_created_for_the_user = (
        PackageAccessRequest.get_by_package_user_and_status(
            pkg.get("id"), user.get("id"), "pending"
        )
    )

    if len(is_there_request_access_already_created_for_the_user) > 0:
        return {
            "success": False,
            "errors": {"validation": [_("Request already created for this resource")]},
        }

    access_request = PackageAccessRequest.create(
        package_id=pkg.get("id"),
        user_id=user.get("id"),
        org_id=pkg.get("organization").get("id"),
        message=data_dict.get("message"),
        user_organization=(data_dict.get("user_organization") or "").strip() or None,
    )
    emit_access_request(
        "created",
        "success",
        request_id=access_request.id,
        package_id=pkg.get("id"),
        requester_id=user.get("id"),
    )

    site_title = os.environ.get("CKAN_FRONTEND_SITE_TITLE")

    email_notification_dict = {
        "user_id": user.get("id"),
        "site_title": site_title,
        "user_name": user.get("full_name")
        or user.get("display_name")
        or user.get("name"),
        "user_email": user.get("email"),
        "package_name": pkg.get("name") or pkg.get("id"),
        "package_title": pkg.get("title") or pkg.get("name") or pkg.get("id"),
        "package_id": pkg.get("id"),
        "user_organization": data_dict.get("user_organization", ""),
        "org_id": pkg.get("organization").get("id"),
        "package_type": pkg.get("type"),
        "message": data_dict.get("message"),
    }

    success = send_request_mail_to_org_admins(email_notification_dict)

    return {
        "success": success,
        "message": (
            "Your request was sent successfully"
            if success
            else "Your request was not registered"
        ),
    }


@tk.chained_action
def package_update(up_func, context, data_dict):
    data_dict = _convert_dct_to_stringify_json(data_dict)
    remove_collaborators_of_package_and_notify_on_restricted_field_change(data_dict)
    result = up_func(context, data_dict)
    return result


def remove_collaborators_of_package_and_notify_on_restricted_field_change(pkg):
    is_restricted = pkg.get("is_restricted")
    if not is_restricted or is_restricted == "True":
        return

    pkg_before_update = tk.get_action("package_show")(
        {"ignore_auth": True}, {"id": pkg.get("id")}
    )

    if not pkg_before_update.get("is_restricted"):
        return

    org_id = pkg_before_update.get("organization").get("id")
    package_link = f"{os.environ.get('CKAN_FRONTEND_SITE_URL')}/{pkg_before_update.get('organization').get('name')}/{pkg.get('name')}"
    site_title = os.environ.get("CKAN_FRONTEND_SITE_TITLE")
    site_url = os.environ.get("CKAN_FRONTEND_SITE_URL")
    pkg_id = pkg_before_update.get("id")

    package_collaborators = tk.get_action("package_collaborator_list")(
        {"ignore_auth": True}, {"id": pkg_id}
    )

    delete_collaborator_action = tk.get_action("package_collaborator_delete")

    user_show_action = tk.get_action("user_show")

    for collaborator in package_collaborators:
        delete_collaborator_action(
            {"ignore_auth": True},
            {"id": pkg_id, "user_id": collaborator.get("user_id")},
        )

        user = user_show_action(
            {"ignore_auth": True, "keep_email": True},
            {"id": collaborator.get("user_id")},
        )

        mail_rejected_user(
            {
                "user_id": user.get("id"),
                "site_url": site_url,
                "site_title": site_title,
                "package_link": package_link,
                "user_name": user.get("full_name")
                or user.get("display_name")
                or user.get("name"),
                "user_email": user.get("email"),
                "package_name": pkg.get("name") or pkg_id,
                "package_title": pkg.get("title") or pkg.get("name") or pkg_id,
                "package_id": pkg_id,
                "org_id": org_id,
                "package_type": pkg.get("type"),
            },
            "",
            "revoked",
        )


def _get_dataset_schema_frequency_options():
    schema = scheming_get_dataset_schema("dataset")
    schema_dataset_fields = schema.get("dataset_fields")
    frequency_field = scheming_field_by_name(schema_dataset_fields, "frequency")
    frequencies = scheming_field_choices(frequency_field)
    return frequencies


def _transform_package_show(package_dict, frequencies, context):
    resources = package_dict.get("resources", [])
    regular_resources = list(
        filter(lambda x: x.get("resource_type") == "regular", resources)
    )
    frequency = package_dict.get("frequency", None)

    max_last_modified = None
    for resource in regular_resources:
        last_modified = resource.get("last_modified")
        datastore_modified = resource.get("last_datastore_modified")
        metadata_modified = resource.get("metadata_modified")

        dates = [max_last_modified, datastore_modified, last_modified]
        # Only use metadata_modified if both dates are unset
        if not any(dates):
            dates.append(metadata_modified)

        dates = list(filter(lambda x: x is not None, dates))
        max_last_modified = max(dates)

    package_dict["last_data_update"] = max_last_modified

    expiration = None
    for f in frequencies:
        value = f.get("value")
        if value == frequency:
            expiration = f.get("expiration")

    is_up_to_date = None
    if expiration is not None and max_last_modified is not None:
        now = datetime.datetime.utcnow()
        last_data_update_date = datetime.datetime.fromisoformat(max_last_modified)
        update_required_after = last_data_update_date + datetime.timedelta(**expiration)
        is_up_to_date = now < update_required_after

    package_dict["is_up_to_date"] = is_up_to_date

    # Internal calls feed package_update, which would save the hidden URLs.
    package_dict["has_access_to_resources"] = bool(
        context.get("ignore_auth")
        or not data_access.is_restricted(package_dict)
        or data_access.has_restricted_access(
            data_access.context_user(context),
            package_dict.get("id"),
            package_dict.get("owner_org"),
        )
    )

    if not package_dict["has_access_to_resources"]:
        package_dict["resources"] = hide_resources_field(package_dict["resources"])


def user_login(context, data_dict):
    try:
        frontend_secret = os.getenv("CKANEXT__SSE__CLIENT_AUTH_SECRET")
        client_secret = data_dict["client_secret"]

        if frontend_secret != client_secret:
            return {
                "errors": {"auth": [_("Unable to authenticate user")]},
                "error_summary": {
                    _("auth"): _("Client not authorized to authenticate")
                },
            }

        session = context["session"]
        email = data_dict["email"]
        model = context["model"]
        context["ignore_auth"] = True

        if not email:
            return generic_error_message

        user = (
            session.query(model.User)
            .filter(func.lower(model.User.email) == func.lower(email))
            .first()
        )

        if not user:
            # A placeholder nobody is ever told: this account authenticates
            # through the frontend's shared secret and the API token issued
            # below, never through this password. It still has to satisfy the
            # password policy, or ``user_create`` would reject it.
            password = generate_password()

            user_name = _available_user_name(session, model, email)

            user = tk.get_action("user_create")(
                context,
                {
                    "name": user_name,
                    "display_name": data_dict["name"],
                    "fullname": data_dict["name"],
                    "email": email,
                    "password": password,
                    "state": "active",
                },
            )
        else:
            if user.state == "pending":
                user.state = "active"
                session.add(user)
                session.commit()
            elif user.state == "deleted":
                # Surface *why* so the frontend can tailor its message and offer
                # reactivation for an inactivity disablement rather than a
                # generic "contact support".
                ssen_extras = (user.plugin_extras or {}).get("ssen") or {}
                disabled_reason = ssen_extras.get("disabled_reason")
                support = os.environ.get(
                    "CKANEXT__SSE__ADMINS_EMAIL", "support@datopian.com")
                if disabled_reason == "inactivity":
                    message = _(
                        "Your account has been disabled due to inactivity. "
                        "You can request reactivation, or contact %(support)s "
                        "for assistance."
                    ) % {"support": support}
                else:
                    message = _(
                        "User account has been deleted. If you believe this "
                        "was done in error, please contact support at "
                        "%(support)s for assistance."
                    ) % {"support": support}
                error = {
                    "errors": {"auth": [_("Unable to authenticate user")]},
                    "error_summary": {_("auth"): message},
                    "disabled_reason": disabled_reason,
                }

                log.error(error)
                return error
            user = user.as_dict()

        return _generate_token(context, user)
    except Exception as e:
        log.error(e)
        return json.dumps({"error": True})


def reactivation_request(context, data_dict):
    """Record a request to reactivate an inactivity-disabled account.

    Called by the frontend after the user authenticated with the IdP (so the
    email is verified) but CKAN reported the account disabled. Authorised by
    the shared client secret, like ``user_login``. Always returns the same
    neutral result, so it cannot be used to probe which accounts exist or are
    disabled. Recording only sets a flag; a sysadmin still approves.
    """
    frontend_secret = os.getenv("CKANEXT__SSE__CLIENT_AUTH_SECRET")
    if not frontend_secret or data_dict.get("client_secret") != frontend_secret:
        return {"errors": {"auth": [_("Client not authorized")]}}

    neutral = {"requested": True}
    email = (data_dict.get("email") or "").strip()
    if not email:
        return neutral

    session = context["session"]
    model = context["model"]
    user = (
        session.query(model.User)
        .filter(func.lower(model.User.email) == func.lower(email))
        .first()
    )
    if user is not None and user.state == "deleted":
        extras = dict(user.plugin_extras or {})
        ssen = dict(extras.get("ssen") or {})
        if ssen.get("disabled_reason") == "inactivity":
            ssen["reactivation_requested_at"] = \
                datetime.datetime.utcnow().isoformat()
            extras["ssen"] = ssen
            user.plugin_extras = extras
            session.commit()
    return neutral


def _available_user_name(session, model, email):
    """A free CKAN user name made from the email's local part.

    ``david@example.com`` becomes ``david``, or ``david_2``, ``david_3`` and
    so on when that name is taken, so a new user never fails to get an
    account because someone with the same local part signed up first.
    """
    base = "".join(
        c.lower() if c.isalnum() else "_" for c in email.split("@")[0]
    )
    # CKAN names are 2 to 100 characters; leave room for the suffix.
    base = base[:90]
    if len(base) < 2:
        base = (base + "_user").lstrip("_") or "user"

    def taken(name):
        # CKAN's name_validator refuses these even when no user has them.
        if name in ("new", "edit", "search"):
            return True
        return session.query(model.User.id).filter(model.User.name == name).first() is not None

    if not taken(base):
        return base
    for n in range(2, 1000):
        name = "{}_{}".format(base, n)
        if not taken(name):
            return name
    return "{}_{}".format(base, uuid.uuid4().hex[:8])


def _generate_token(context, user):
    context["ignore_auth"] = True
    user["frontend_token"] = None

    try:
        api_tokens = tk.get_action("api_token_list")(context, {"user_id": user["name"]})

        for token in api_tokens:
            if token["name"] == "frontend_token":
                tk.get_action("api_token_revoke")(context, {"jti": token["id"]})

        frontend_token = tk.get_action("api_token_create")(
            context, {"user": user["name"], "name": "frontend_token"}
        )

        user["frontend_token"] = frontend_token.get("token")

    except Exception as e:
        log.error(e)

    return user


@tk.side_effect_free
@tk.chained_action
def package_show(up_func, context, data_dict):
    result = up_func(context, data_dict)
    formats = set()
    for resource in result["resources"]:
        if resource.get("format") and resource.get("resource_type") != "documentation":
            formats.add(resource.get("format"))
    result["format"] = list(formats)

    frequencies = _get_dataset_schema_frequency_options()
    _transform_package_show(result, frequencies, context)

    return result


def hide_resources_field(resources=[]):
    if not resources or len(resources) == 0:
        return []

    for resource in resources:
        if resource.get("resource_type") != "documentation":
            resource["url"] = None

    return resources


@tk.side_effect_free
def search_package_list(context, data_dict):
    """Return a list of datasets that match the given query.
    :param q: the query string
    :type q: string
    :param limit: the maximum number of results to return
    :type limit: int
    :rtype: list of dictionaries
    """
    model = context["model"]
    session = context["session"]
    q = data_dict.get("q", "")
    limit = data_dict.get("limit", 10)

    if not q:
        return []

    query = (
        session.query(model.Package.name, model.Package.title)
        .filter(model.Package.state == "active")
        .filter(model.Package.private == False)
        .filter(
            or_(
                model.Package.name.ilike("%{0}%".format(q)),
                model.Package.title.ilike("%{0}%".format(q)),
            )
        )
        .limit(limit)
    )

    return [name for name, title in query.all()]


@tk.side_effect_free
@tk.chained_action
def package_search(up_func, context, data_dict):
    result = up_func(context, data_dict)
    datasets = result.get("results", [])
    frequencies = _get_dataset_schema_frequency_options()
    for d in datasets:
        _transform_package_show(d, frequencies, context)
    return result


@tk.side_effect_free
def user_extras(context, data_dict):
    current_user = tk.current_user
    if current_user.is_anonymous:
        raise NotAuthorized("Anonymous users are not allowed to use the API")

    user_id = current_user.id
    user = model.User.get(user_id)
    # A user who has never had extras set has ``plugin_extras`` of ``None``;
    # ``None.get`` would 500 this action.
    plugin_extras = user.plugin_extras or {}
    ssen_plugin_extras = plugin_extras.get("ssen")

    result = {}
    # Lets the portal's Smart Meter API attribute its audit events, since the
    # token it is called with carries no username.
    result["name"] = user.name
    result["is_verified_user"] = False
    if ssen_plugin_extras and "is_verified_user" in ssen_plugin_extras:
        result["is_verified_user"] = asbool(ssen_plugin_extras["is_verified_user"])

    # Whether a Smart Meter token already exists, so the UI can offer "Generate"
    # or "Regenerate" without ever reading the token value back (it cannot be).
    ctx = {"model": model, "user": user.name, "auth_user_obj": current_user}
    tokens = tk.get_action("api_token_list")(ctx, {"user_id": user.name})
    result["has_smart_meter_token"] = any(
        t["name"] == SMART_METER_TOKEN_NAME for t in tokens)
    result["has_data_api_token"] = any(
        t["name"] == DATA_API_TOKEN_NAME for t in tokens)

    return result


# The single named token the Smart Meter API accepts. Scoped by
# ``ckanext.sse.token_scope`` to ``user_extras`` only, so even though it never
# expires a leak grants nothing but the verification check.
SMART_METER_TOKEN_NAME = "smart_meter_token"

# The user's read-only Data API token. Scoped by ``ckanext.sse.token_scope`` to
# data and metadata reads; never expires, regenerating revokes the previous one.
DATA_API_TOKEN_NAME = "data_api_token"


def smart_meter_token_create(context, data_dict):
    """Generate (or regenerate) the caller's Smart Meter API token.

    One named, non-expiring token per user. Regenerating revokes the previous
    one first, so a user who suspects theirs is compromised retires it by
    issuing a new one -- the revocation that stands in for expiry. Always
    operates on the current user: a token is a personal credential, and nobody
    mints anyone else's.

    Returned once, in ``result.token``; it cannot be read back afterwards, the
    same as any CKAN API token.
    """
    return _regenerate_named_token(
        SMART_METER_TOKEN_NAME,
        _("You must be signed in to manage a Smart Meter token."))


def data_api_token_create(context, data_dict):
    """Generate (or regenerate) the caller's read-only Data API token.

    Works like ``smart_meter_token_create``: one non-expiring token per user,
    regenerating revokes the previous one, returned once in ``result.token``.
    """
    return _regenerate_named_token(
        DATA_API_TOKEN_NAME,
        _("You must be signed in to manage a Data API token."))


def _regenerate_named_token(name, signed_out_message):
    current_user = tk.current_user
    if current_user is None or current_user.is_anonymous:
        raise NotAuthorized(signed_out_message)

    user_name = current_user.name
    ctx = {"model": model, "user": user_name, "auth_user_obj": current_user}

    for token in tk.get_action("api_token_list")(ctx, {"user_id": user_name}):
        if token["name"] == name:
            tk.get_action("api_token_revoke")(ctx, {"jti": token["id"]})

    created = tk.get_action("api_token_create")(
        ctx, {"user": user_name, "name": name})

    return {"token": created.get("token")}


@logic.validate(data_reuse_schema)
def data_reuse_create(context, data_dict):
    """
    Create a data reuse submission (examples or ideas).

    This is the recommended action for handling both usage examples and ideas.
    Supports more detailed fields for better categorization.
    """
    tk.check_access("data_reuse_create", context, data_dict)

    # Set user_id to current user if not provided and user is logged in
    if not data_dict.get("user_id") and not tk.current_user.is_anonymous:
        data_dict["user_id"] = tk.current_user.id

    try:

        # remove any key fields that are not part of the form data
        form_data = {
            k: v
            for k, v in data_dict.items()
            if k not in ["id", "user_id", "package_id", "reuse_type"]
        }

        upload = uploader.get_uploader("reuse")
        upload.update_data_dict(data_dict, "image_url", "image_upload", "clear_upload")

        upload.upload(uploader.get_max_image_size())

        if form_data.get("image_upload"):
            form_data.pop("image_upload")
            form_data["image_url"] = (
                f"{tk.config.get('ckan.site_url')}/uploads/reuse/{data_dict['image_url']}"
            )

        submission = FormResponse.create(
            type=data_dict["reuse_type"],
            data=form_data,
            user_id=data_dict.get("user_id"),
            package_id=data_dict["package_id"],
            state="pending",
        )
        reuse_email_notification(submission.as_dict(), _type="new")
        return {
            "id": submission.id,
            "form_type": submission.type,
            "data": submission.data,
            "submitted_at": submission.submitted_at.isoformat(),
            "user_id": submission.user_id,
            "package_id": submission.package_id,
        }

    except Exception as e:
        log.error(f"Error creating data reuse submission: {str(e)}")
        raise tk.ValidationError(f"Failed to create data reuse submission: {str(e)}")


PUBLIC_REUSE_DATA_FIELDS = (
    "title",
    "description",
    "label",
    "image_url",
    "organisation_name",
    "dashboard_url",
)


def _is_reuse_moderator(context):
    """
    Whether the caller moderates data reuse submissions.

    Moderators see submissions in full - everyone else gets the public fields.
    Internal calls (ignore_auth) count as moderators.
    """
    if context.get("ignore_auth"):
        return True

    user = context.get("auth_user_obj")

    return bool(user and not user.is_anonymous and user.sysadmin)


def _public_reuse_dict(submission_dict):
    """
    Drop the submitter's personal details from a submission.

    The submission `data` is free-form JSONB holding both the fields the
    portal renders and the ones only moderators should see (email address,
    name, job title, contact preferences), so allowlist the public ones
    rather than denylisting the rest.
    """
    data = submission_dict.get("data") or {}
    public_data = {k: v for k, v in data.items() if k in PUBLIC_REUSE_DATA_FIELDS}

    if not asbool(data.get("visible_org_permission") or False):
        public_data["organisation_name"] = None

    submission_dict["data"] = public_data
    submission_dict.pop("user_id", None)

    return submission_dict


def _reuse_dataset_dict(context, package_id):
    """
    The dataset a submission points at, or None when the caller cannot see it.
    """
    try:
        return tk.get_action("package_show")(context, {"id": package_id})
    except (tk.NotAuthorized, tk.ObjectNotFound):
        return None


@tk.side_effect_free
def data_reuse_list(context, data_dict):
    """
    List data reuse submissions with optional filtering.

    :param package_id: Optional package ID filter
    :param reuse_type: Optional submission type filter ('Example' or 'Idea')
    :param label: Optional label filter
    :param organisation_type: Optional organisation type filter
    :param showcase_approved: Optional filter for showcase approved submissions
    :param limit: Optional limit (default 100)
    :param offset: Optional offset (default 0)
    :param include_dataset Optional to include the dataset dict
    :return: List of data reuse submissions


    """
    tk.check_access("data_reuse_list", context, data_dict)

    reuse_type = data_dict.get("reuse_type")
    limit = int(data_dict.get("limit", 100))
    offset = int(data_dict.get("offset", 0))
    include_all = tk.asbool(data_dict.get("include_all", False))
    include_dataset = tk.asbool(data_dict.get("include_dataset", False))

    if reuse_type:
        submissions = FormResponse.get_by_form_type(reuse_type, include_all=include_all)
    else:
        submissions = FormResponse.get_all(include_all=include_all)

    total_count = len(submissions)
    submissions = submissions[offset : offset + limit]
    is_moderator = _is_reuse_moderator(context)
    result = []
    for submission in submissions:
        submission_dict = submission.as_dict()
        if not is_moderator:
            submission_dict = _public_reuse_dict(submission_dict)
        if include_dataset and submission.package_id:
            dataset = _reuse_dataset_dict(context, submission.package_id)
            if dataset is not None:
                submission_dict["dataset"] = dataset
        result.append(submission_dict)

    return {
        "data": result,
        "count": len(result),
        "total_count": total_count,
        "limit": limit,
        "offset": offset,
    }


@tk.side_effect_free
def data_reuse_show(context, data_dict):
    """
    Show a specific data reuse submission by ID.

    :param id: The ID of the submission to retrieve
    :return: The data reuse submission details
    """
    tk.check_access("data_reuse_show", context, data_dict)
    id = tk.get_or_bust(data_dict, "id")
    include_all = tk.asbool(data_dict.get("include_all", False))
    include_dataset = tk.asbool(data_dict.get("include_dataset", False))

    submission = FormResponse.get(id, include_all=include_all)
    if not submission:
        raise tk.ObjectNotFound("Data reuse submission not found")

    submission_dict = submission.as_dict()
    if not _is_reuse_moderator(context):
        submission_dict = _public_reuse_dict(submission_dict)
    if include_dataset and submission.package_id:
        dataset = _reuse_dataset_dict(context, submission.package_id)
        if dataset is not None:
            submission_dict["dataset"] = dataset
    return submission_dict


@logic.validate(data_reuse_schema)
def data_reuse_update(context, data_dict):
    """
    Update an existing data reuse submission.

    :param id: The ID of the submission to update
    :return: The updated submission details
    """
    tk.check_access("data_reuse_update", context, data_dict)

    id = tk.get_or_bust(data_dict, "id")

    submission = FormResponse.get(id, include_all=True)
    if not submission:
        raise tk.ObjectNotFound("Data reuse submission not found")

    if "state" in data_dict and not _is_reuse_moderator(context):
        raise tk.NotAuthorized(
            _("Only sysadmins can change the state of a data reuse submission")
        )

    # Remove any key fields that are not part of the form data
    form_data = {
        k: v
        for k, v in data_dict.items()
        if k not in ["id", "user_id", "package_id", "reuse_type"]
    }

    try:
        upload = uploader.get_uploader("reuse")
        upload.update_data_dict(data_dict, "image_url", "image_upload", "clear_upload")

        upload.upload(uploader.get_max_image_size())

        if form_data.get("image_upload"):
            form_data.pop("image_upload")
            form_data["image_url"] = (
                f"{tk.config.get('ckan.site_url')}/uploads/reuse/{data_dict['image_url']}"
            )

        updated_submission = FormResponse.update(id, **form_data)

        return {
            "id": updated_submission.id,
            "type": updated_submission.type,
            "data": updated_submission.data,
            "submitted_at": updated_submission.submitted_at.isoformat(),
            "user_id": updated_submission.user_id,
            "package_id": updated_submission.package_id,
        }

    except Exception as e:
        log.error(f"Error updating data reuse submission: {str(e)}")
        raise tk.ValidationError(f"Failed to update data reuse submission: {str(e)}")


def data_reuse_patch(context, data_dict):
    """
    Patch an existing data reuse submission.
    """
    tk.check_access("data_reuse_update", context, data_dict)

    if not _is_reuse_moderator(context):
        raise tk.NotAuthorized(
            _("Only reuse moderators can patch data reuse submissions")
        )

    id = tk.get_or_bust(data_dict, "id")
    feedback = data_dict.get("feedback")

    submission = FormResponse.get(id, include_all=True)
    if not submission:
        raise tk.ObjectNotFound("Data reuse submission not found")

    # Read the row itself rather than going through data_reuse_show: the patched
    # dict is written straight back to the database, and a redacted read would
    # erase the submitter's details.
    existing_dict = submission.as_dict()
    patched_dict = dict(existing_dict)
    patched_dict.update(data_dict)

    old_state = existing_dict.get("state")
    new_state = data_dict.get("state")

    # `feedback` is not a column, so update() would silently drop it and the
    # submitter could never read it once the email stops carrying it. Keep it
    # (and when the decision happened) in the JSONB payload. The public
    # redaction in _public_reuse_dict is an allow-list, so neither leaks.
    if old_state == "pending" and new_state in ["approved", "rejected"]:
        decided_data = dict(existing_dict.get("data") or {})
        decided_data["decided_at"] = datetime.datetime.utcnow().isoformat()
        if feedback:
            decided_data["feedback"] = feedback
        patched_dict["data"] = decided_data
    patched_dict.pop("feedback", None)

    submission = FormResponse.update(id, **patched_dict)
    if old_state == "pending" and new_state in ["approved", "rejected"]:
        reuse_email_notification(submission.as_dict(), _type=new_state, feedback=feedback)

    return submission.as_dict()


@tk.side_effect_free
def my_data_reuse_submissions(context, data_dict):
    """List the signed-in user's own data reuse submissions, newest first.

    Takes no user id: rows are always the caller's. This is where a submitter
    reads the moderators' feedback, which is no longer sent by email
    (SC-8 / AC-21). Feedback is only returned for rejected submissions.
    """
    tk.check_access("my_data_reuse_submissions", context, data_dict)
    # CKAN lets an anonymous caller through an auth function that returns
    # success, so refuse here instead of returning an empty list.
    if tk.current_user.is_anonymous:
        raise tk.NotAuthorized

    submissions = FormResponse.get_by_user(tk.current_user.id, include_all=True)
    submissions.sort(
        key=lambda x: x.submitted_at or datetime.datetime.min, reverse=True)

    result = []
    for sub in submissions:
        data = sub.data or {}
        pkg = sub.package
        org = model.Group.get(pkg.owner_org) if pkg and pkg.owner_org else None
        result.append({
            "id": sub.id,
            "type": sub.type,
            "state": sub.state,
            "title": data.get("title"),
            "submitted_at": sub.submitted_at.isoformat() if sub.submitted_at else None,
            "decided_at": data.get("decided_at"),
            "feedback": data.get("feedback") if sub.state == "rejected" else None,
            "package_name": pkg.name if pkg else None,
            "package_title": (pkg.title or pkg.name) if pkg else None,
            "organization_name": org.name if org else None,
        })
    return result


def data_reuse_delete(context, data_dict):
    """
    Delete a data reuse submission.

    :param id: The ID of the submission to delete
    :return: Success confirmation
    """
    tk.check_access("data_reuse_delete", context, data_dict)

    id = tk.get_or_bust(data_dict, "id")

    submission = FormResponse.get(id)
    if not submission:
        raise tk.ObjectNotFound("Data reuse submission not found")

    try:
        success = FormResponse.delete(id)
        if success:
            return {
                "id": id,
                "success": True,
                "message": "Data reuse submission deleted successfully",
            }
        else:
            raise tk.ValidationError("Failed to delete data reuse submission")

    except Exception as e:
        log.error(f"Error deleting data reuse submission: {str(e)}")
        raise tk.ValidationError(f"Failed to delete data reuse submission: {str(e)}")


@tk.side_effect_free
def resources_stats(context, data_dict):
    session = model.Session()

    # Query: count resources grouped by resource_type for public, active packages
    q = (
        session.query(
            model.Resource.resource_type,
            func.count(model.Resource.id)
        )
        .join(model.Package, model.Resource.package_id == model.Package.id)
        .filter(model.Package.private == False, model.Package.state == "active")
        .group_by(model.Resource.resource_type)
    )

    counts = {}
    for res_type, cnt in q:
        key = res_type.strip() if res_type and res_type.strip() else "none"
        counts[key] = int(cnt)

    return counts


@tk.chained_action
@tk.side_effect_free
def datastore_search_sql(original_action, context, data_dict):
    """
    Reject anonymous callers before the query reaches the database.

    The auth function is not enough: ``check_access`` runs after
    ``search_sql`` has already EXPLAINed the SQL, so anonymous callers could
    probe for tables and columns through planner errors.
    """
    user_obj = context.get('auth_user_obj')
    anonymous = user_obj is None or getattr(user_obj, 'is_anonymous', False)

    if anonymous and not context.get('user'):
        raise tk.NotAuthorized(
            _('datastore_search_sql is available to authenticated users only')
        )

    return original_action(context, data_dict)
