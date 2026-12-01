import datetime
import logging
import os
from typing import cast

import requests

import ckan.lib.base as base
import ckan.logic as logic
import ckan.model as model
from ckan.common import _, asbool, current_user, request
from ckan.lib.helpers import helper_functions as h
from ckan.types import Context
from flask import Blueprint

from ckanext.sse import account_lifecycle, password_policy
from ckanext.sse.audit import emit_audit_log

log = logging.getLogger(__name__)

blueprint = Blueprint("ssen-admin", __name__, url_prefix="/ckan-admin")


def _require_sysadmin():
    """These pages list and act on disabled accounts, so gate them tightly."""
    if (current_user is None or current_user.is_anonymous
            or not getattr(current_user, "sysadmin", False)):
        return base.abort(403, _("Need to be a system administrator to "
                                 "manage this."))
    return None


def _get_verified_users():
    q = model.Session.query(model.User).filter(
        model.User.plugin_extras["ssen"]["is_verified_user"].astext == "true",
        model.User.state == "active",
    )
    return q


def verified_users_index() -> str:
    data = dict(verified_users=[a.name for a in _get_verified_users()])
    return base.render("admin/verified-users.html", extra_vars=data)


def verified_users():
    username = request.form.get("username")
    status = asbool(request.form.get("status"))

    user_obj = model.User.get(username)
    if user_obj is None:
        return base.abort(404, _("User not found"))
    # user_patch replaces plugin_extras whole, so send the merged dict or the
    # other ssen keys (Entra oid, lifecycle state, current session) are lost.
    extras = dict(user_obj.plugin_extras or {})
    ssen = dict(extras.get("ssen") or {})
    ssen["is_verified_user"] = status
    extras["ssen"] = ssen

    try:
        context = cast(
            Context,
            {
                "model": model,
                "session": model.Session,
                "user": current_user.name,
                "auth_user_obj": current_user,
            },
        )
        data_dict = {"id": username, "plugin_extras": extras}
        user = logic.get_action("user_patch")(context, data_dict)
    except logic.NotAuthorized:
        return base.abort(403, _("Not authorized to promote user to verified user"))
    except logic.NotFound:
        return base.abort(404, _("User not found"))

    if status:
        h.flash_success(_("Promoted {} to verified user".format(user["display_name"])))
    else:
        h.flash_success(
            _("Revoked verified user permission from {}".format(user["display_name"]))
        )
    return h.redirect_to("ssen-admin.verified_users_index")


blueprint.add_url_rule(
    "/verified-users", methods=["GET"], view_func=verified_users_index
)

blueprint.add_url_rule(rule=u'/verified-users', view_func=verified_users, methods=['POST'])


def _ssen(user):
    return (user.plugin_extras or {}).get("ssen") or {}


def reactivate_users_index() -> str:
    denied = _require_sysadmin()
    if denied is not None:
        return denied
    disabled = account_lifecycle.inactivity_disabled_users()
    requested = [u.name for u in disabled if _ssen(u).get("reactivation_requested_at")]
    data = dict(
        disabled_users=[u.name for u in disabled],
        requested_users=requested,
    )
    return base.render("admin/reactivate-users.html", extra_vars=data)


def reactivate_user():
    denied = _require_sysadmin()
    if denied is not None:
        return denied
    username = request.form.get("username")
    user = account_lifecycle.reactivate(username)
    if user is None:
        return base.abort(404, _("User not found"))
    h.flash_success(_("Reactivated {}".format(user.name)))
    return h.redirect_to("ssen-admin.reactivate_users_index")


blueprint.add_url_rule(
    "/reactivate-users", methods=["GET"], view_func=reactivate_users_index
)
blueprint.add_url_rule(
    "/reactivate-users", methods=["POST"], view_func=reactivate_user
)


def force_expire_index() -> str:
    denied = _require_sysadmin()
    if denied is not None:
        return denied
    return base.render("admin/force-expire.html", extra_vars={})


def force_expire_password():
    denied = _require_sysadmin()
    if denied is not None:
        return denied
    username = request.form.get("username")
    user = password_policy.force_expire(username)
    emit_audit_log(
        action="admin_action",
        status="success" if user is not None else "failure",
        user_name=current_user.name,
        user_id=current_user.id,
        message="Password expiry forced for {} by {}".format(
            username, current_user.name),
        admin_action="force_password_expiry",
        target_user=username,
    )
    if user is None:
        h.flash_error(
            _("No local password to expire for {} (an SSO-only account has "
              "none).").format(username or _("that user")))
    else:
        h.flash_success(
            _("{} will be required to change their password at next "
              "sign-in.").format(user.name))
    return h.redirect_to("ssen-admin.force_expire_index")


blueprint.add_url_rule(
    "/force-expire-password", methods=["GET"], view_func=force_expire_index
)
blueprint.add_url_rule(
    "/force-expire-password", methods=["POST"], view_func=force_expire_password
)


def daily_report_index() -> str:
    denied = _require_sysadmin()
    if denied is not None:
        return denied
    context = cast(
        Context,
        {
            "model": model,
            "session": model.Session,
            "user": current_user.name,
            "auth_user_obj": current_user,
        },
    )
    # Same action the daily report email used to be built from; it is
    # sysadmin-only on its own, and returns an errors dict (not a list) if not.
    result = logic.get_action("daily_report_activity")(context, {})
    users = result if isinstance(result, list) else []
    day = _yesterday()
    repo = _content_repo()
    return base.render(
        "admin/daily-report.html",
        extra_vars={
            "users": users,
            "report_date": day,
            "content_repo": repo,
            "commits": _content_commits(repo, day),
        },
    )


def _yesterday():
    # The action reports the previous server day (datetime.date.today() - 1).
    return datetime.date.today() - datetime.timedelta(days=1)


def _content_repo():
    # Same repository the Prefect daily report email counts commits for
    # (its `ssen_repo_to_get_commits` variable).
    return os.environ.get("CKANEXT__SSE__DAILY_REPORT_REPO") or "datopian/ssen-content"


def _content_commits(repo, day):
    """Commits made to the static content repository on ``day`` (UTC).

    Returns a list of dicts (author, message, time, url), or None when GitHub
    could not be reached: the page then says so rather than failing, since the
    CKAN activity above is useful on its own.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ckanext-sse-daily-report",
    }
    # The repository is public, so a token is optional; it only raises the
    # rate limit.
    token = os.environ.get("CKANEXT__SSE__DAILY_REPORT_GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    since = datetime.datetime.combine(day, datetime.time.min)
    until = since + datetime.timedelta(days=1)
    try:
        response = requests.get(
            "https://api.github.com/repos/{}/commits".format(repo),
            params={
                "since": since.isoformat() + "Z",
                "until": until.isoformat() + "Z",
                "per_page": 100,
            },
            headers=headers,
            timeout=10,
        )
        response.raise_for_status()
        raw = response.json()
    except Exception as e:
        # Only the kind of error is logged: the text can include the URL or
        # response body.
        log.warning("Could not load content repo commits: %s", type(e).__name__)
        return None
    commits = []
    for item in raw if isinstance(raw, list) else []:
        commit = item.get("commit") or {}
        author = commit.get("author") or {}
        commits.append({
            "author": author.get("name") or "Unknown",
            "message": (commit.get("message") or "").splitlines()[0] if commit.get("message") else "",
            "time": author.get("date") or "",
            "url": item.get("html_url") or "",
        })
    # GitHub lists newest first; the report reads oldest first like the activity.
    commits.reverse()
    return commits


blueprint.add_url_rule(
    "/daily-report", methods=["GET"], view_func=daily_report_index
)
