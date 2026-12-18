"""Tests for ckanext.sse.token_scope (#325, #331).

These mint real CKAN API tokens, so the ini used to run them must configure the
API-token JWT secret (``api_token.jwt.encode.secret`` /
``api_token.jwt.decode.secret``); the Docker development ini already does.
"""

import pytest

import ckan.lib.api_token as api_token
import ckan.model as model
import ckan.plugins.toolkit as toolkit
from ckan.tests import factories

from ckanext.sse import token_scope as ts

# factories.User defaults to a 10-character faker password, which the SSE
# password policy (min 12) rejects. These tests only need a valid user, so
# they pass a policy-compliant password.
STRONG_PASSWORD = "Tr0mb0ne-Yak!79"


def make_token(user_name, name):
    """A raw API token string for ``user_name`` with the given ``name``."""
    result = toolkit.get_action("api_token_create")(
        {"ignore_auth": True, "model": model, "user": user_name},
        {"user": user_name, "name": name},
    )
    return result["token"]


def action_context(app, raw_token, action):
    """A request context that looks like an action-API call with a token."""
    return app.flask_app.test_request_context(
        "/api/3/action/{}".format(action),
        method="POST",
        headers={"Authorization": raw_token},
        environ_overrides={"beaker.session": {}},
    )


@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestAllowlists:
    def test_frontend_allows_the_audited_actions(self):
        for action in ("package_show", "package_list", "package_search",
                       "resource_show", "user_extras", "user_show",
                       # the reads that carry the token in the data explorer,
                       # map and viz builders -- omitting these 403s those pages
                       "datastore_search_sql", "datastore_search",
                       "datastore_info",
                       "group_show", "organization_show", "license_list",
                       "data_reuse_create", "request_access_to_dataset",
                       "follow_dataset",
                       # portal tabs showing the caller's own decisions
                       "my_access_requests", "my_data_reuse_submissions",
                       "resource_activity_page",
                       # the frontend triggers Smart Meter token regeneration
                       "smart_meter_token_create",
                       # personal dashboards, managed from the portal
                       "sse_dashboard_create", "sse_dashboard_show",
                       "sse_dashboard_list", "sse_dashboard_update",
                       "sse_dashboard_delete"):
            assert action in ts.FRONTEND_TOKEN_ACTIONS

    def test_frontend_blocks_every_write_and_admin_action(self):
        """The point of scoping: a leaked frontend token cannot do these."""
        for action in ("package_create", "package_update", "package_patch",
                       "package_delete", "resource_create", "resource_delete",
                       "datastore_create", "datastore_upsert",
                       "datastore_delete", "user_create", "user_update",
                       "user_patch", "organization_create",
                       "package_collaborator_create",
                       # must never be able to mint another token
                       "api_token_create", "api_token_revoke",
                       "api_token_list"):
            assert action not in ts.FRONTEND_TOKEN_ACTIONS

    def test_frontend_may_regenerate_the_data_api_token(self):
        assert "data_api_token_create" in ts.FRONTEND_TOKEN_ACTIONS

    def test_data_api_token_only_reads(self):
        for action in ("package_show", "package_search", "resource_show",
                       "datastore_search", "datastore_search_sql",
                       "datastore_info", "organization_list"):
            assert action in ts.DATA_API_TOKEN_ACTIONS
        for action in ("package_create", "package_patch", "resource_create",
                       "datastore_create", "datastore_upsert",
                       "datastore_delete", "user_show", "user_update",
                       "user_extras", "request_access_to_dataset",
                       "api_token_create", "api_token_list",
                       "data_api_token_create", "smart_meter_token_create"):
            assert action not in ts.DATA_API_TOKEN_ACTIONS

    def test_smart_meter_is_user_extras_only(self):
        assert ts.SMART_METER_TOKEN_ACTIONS == frozenset({"user_extras"})


@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestEnforcement:
    def test_a_request_with_no_token_is_untouched(self, app):
        with app.flask_app.test_request_context(
                "/api/3/action/package_create",
                environ_overrides={"beaker.session": {}}):
            assert ts.enforce_token_scope() is None

    def test_an_ordinary_named_token_keeps_full_rights(self, app):
        """A personal token is not one of ours, so it is left alone."""
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "my personal token")
        with action_context(app, raw, "package_create"):
            assert ts.enforce_token_scope() is None

    def test_frontend_token_passes_an_allowlisted_action(self, app):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        with action_context(app, raw, "package_show"):
            assert ts.enforce_token_scope() is None

    def test_frontend_token_is_blocked_from_a_write(self, app):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        with action_context(app, raw, "package_create"):
            response = ts.enforce_token_scope()
        assert response is not None
        assert response.status_code == 403

    def test_smart_meter_token_allows_only_user_extras(self, app):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "smart_meter_token")
        with action_context(app, raw, "user_extras"):
            assert ts.enforce_token_scope() is None
        with action_context(app, raw, "package_show"):
            response = ts.enforce_token_scope()
        assert response is not None
        assert response.status_code == 403

    def test_a_scoped_token_is_denied_off_the_action_api(self, app):
        """These tokens have no business on any endpoint but their actions."""
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        with app.flask_app.test_request_context(
                "/dataset", headers={"Authorization": raw},
                environ_overrides={"beaker.session": {}}):
            response = ts.enforce_token_scope()
        assert response is not None
        assert response.status_code == 403


@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestExpiry:
    """Only the frontend token is given a hard ``exp``; others never expire."""

    def test_frontend_token_carries_an_expiry(self):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        claims = api_token.decode(raw)
        assert claims is not None and "exp" in claims
        # exp is iat + the configured TTL (default 35 minutes). iat and exp are
        # stamped microseconds apart and each truncated to a whole second, so
        # allow a 1s slack rather than demanding exact equality.
        ttl = ts._frontend_token_ttl_seconds()
        assert ttl <= claims["exp"] - claims["iat"] <= ttl + 1

    def test_smart_meter_token_never_expires(self):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "smart_meter_token")
        claims = api_token.decode(raw)
        assert claims is not None and "exp" not in claims

    def test_data_api_token_never_expires(self):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "data_api_token")
        claims = api_token.decode(raw)
        assert claims is not None and "exp" not in claims

    def test_a_personal_token_never_expires(self):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "my personal token")
        claims = api_token.decode(raw)
        assert claims is not None and "exp" not in claims

    def test_the_ttl_is_configurable(self, monkeypatch):
        monkeypatch.setenv("CKANEXT__SSE__FRONTEND_TOKEN_TTL_MINUTES", "10")
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        claims = api_token.decode(raw)
        assert 10 * 60 <= claims["exp"] - claims["iat"] <= 10 * 60 + 1

    def test_a_zero_ttl_disables_the_expiry(self, monkeypatch):
        monkeypatch.setenv("CKANEXT__SSE__FRONTEND_TOKEN_TTL_MINUTES", "0")
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "frontend_token")
        claims = api_token.decode(raw)
        assert "exp" not in claims


@pytest.mark.ckan_config("ckan.plugins", "datastore sse")
@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestDataApiTokenCreate:
    def test_generate_and_regenerate(self, app):
        user = factories.User(password=STRONG_PASSWORD)
        portal = {"Authorization": make_token(user["name"], "frontend_token")}

        extras = app.get("/api/3/action/user_extras", headers=portal).json["result"]
        assert extras["has_data_api_token"] is False

        first = app.post("/api/3/action/data_api_token_create", json={},
                         headers=portal).json["result"]["token"]
        extras = app.get("/api/3/action/user_extras", headers=portal).json["result"]
        assert extras["has_data_api_token"] is True
        app.get("/api/3/action/organization_list", headers={"Authorization": first},
                status=200)

        second = app.post("/api/3/action/data_api_token_create", json={},
                          headers=portal).json["result"]["token"]
        assert second != first
        app.get("/api/3/action/organization_list", headers={"Authorization": second},
                status=200)
        # The previous token was revoked.
        assert model.ApiToken.get(api_token.decode(first)["jti"]) is None
        assert model.ApiToken.get(api_token.decode(second)["jti"]) is not None
        names = [t.name for t in model.Session.query(model.ApiToken)
                 .filter(model.ApiToken.user_id == user["id"])]
        assert names.count("data_api_token") == 1

    def test_needs_a_signed_in_user(self, app):
        app.post("/api/3/action/data_api_token_create", json={}, status=403)

    def test_data_api_token_cannot_mint_tokens(self, app):
        user = factories.User(password=STRONG_PASSWORD)
        raw = make_token(user["name"], "data_api_token")
        app.post("/api/3/action/data_api_token_create", json={},
                 headers={"Authorization": raw}, status=403)
