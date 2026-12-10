"""Reset and invite links expire and stay generic (issue 365 row 9)."""

import time

import pytest

import ckan.lib.mailer as mailer
import ckan.model as model
import ckan.plugins.toolkit as tk
from ckan.tests import factories

from ckanext.sse import reset_key

OLD_PASSWORD = "Zq8#Kd4!Vm2@Xw9pLr"
NEW_PASSWORD = "Hy7$Tn3&Bc5%Ge1sQd"


def _expire(user_id):
    """Rewrite the stored key so it expired a minute ago."""
    user = model.User.get(user_id)
    user.reset_key = "%s.%d" % (user.reset_key.split(".")[0], int(time.time()) - 60)
    model.repo.commit()
    return model.User.get(user_id)


@pytest.mark.ckan_config("ckan.plugins", "sse")
@pytest.mark.usefixtures("with_plugins", "clean_db")
class TestResetKeyExpiry:
    def test_new_key_carries_an_expiry_inside_the_default_lifetime(self):
        user = factories.User()
        obj = model.User.get(user["id"])
        mailer.create_reset_key(obj)
        obj = model.User.get(user["id"])
        expiry = reset_key.expires_at(obj.reset_key)
        assert expiry is not None
        assert 0 < expiry - time.time() <= reset_key.DEFAULT_TTL_MINUTES * 60

    @pytest.mark.ckan_config("ckanext.sse.reset_key_ttl_minutes", "5")
    def test_lifetime_is_configurable(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        expiry = reset_key.expires_at(model.User.get(user["id"]).reset_key)
        assert 0 < expiry - time.time() <= 5 * 60

    def test_fresh_link_is_accepted(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        obj = model.User.get(user["id"])
        assert mailer.verify_reset_link(obj, obj.reset_key)

    def test_expired_link_is_refused(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        obj = _expire(user["id"])
        assert not mailer.verify_reset_link(obj, obj.reset_key)

    def test_key_without_expiry_is_refused(self):
        user = factories.User()
        obj = model.User.get(user["id"])
        obj.reset_key = "a" * 32  # what CKAN issued before this was installed
        model.repo.commit()
        obj = model.User.get(user["id"])
        assert not mailer.verify_reset_link(obj, obj.reset_key)

    def test_wrong_key_is_refused(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        assert not mailer.verify_reset_link(model.User.get(user["id"]), "nope")

    def test_new_request_replaces_the_old_link(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        first = model.User.get(user["id"]).reset_key
        mailer.create_reset_key(model.User.get(user["id"]))
        assert not mailer.verify_reset_link(model.User.get(user["id"]), first)

    def test_expired_key_cannot_change_the_password_through_the_api(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        obj = _expire(user["id"])
        with pytest.raises(tk.NotAuthorized):
            tk.get_action("user_update")(
                {"user": "", "ignore_auth": False},
                {"id": user["id"], "email": user["email"], "name": user["name"],
                 "password": NEW_PASSWORD, "reset_key": obj.reset_key},
            )

    def test_fresh_key_can_still_change_the_password_through_the_api(self):
        user = factories.User()
        mailer.create_reset_key(model.User.get(user["id"]))
        obj = model.User.get(user["id"])
        tk.get_action("user_update")(
            {"user": "", "ignore_auth": False},
            {"id": user["id"], "email": user["email"], "name": user["name"],
             "password": NEW_PASSWORD, "reset_key": obj.reset_key},
        )


@pytest.mark.ckan_config("ckan.plugins", "sse")
@pytest.mark.usefixtures("with_plugins", "clean_db")
class TestResetEmailsAreGeneric:
    def test_reset_email_has_link_and_nothing_else_about_the_account(self):
        user = factories.User(name="janedoe", fullname="Jane Doe")
        obj = model.User.get(user["id"])
        mailer.create_reset_key(obj)
        body = mailer.get_reset_link_body(model.User.get(user["id"]))
        assert "key=" in body
        assert "janedoe" not in body and "Jane Doe" not in body
        assert "minutes" in body

    def test_invite_email_omits_organisation_role_and_username(self):
        user = factories.User(name="janedoe")
        org = factories.Organization(title="Secret Org Ltd")
        obj = model.User.get(user["id"])
        mailer.create_reset_key(obj)
        body = mailer.get_invite_body(
            model.User.get(user["id"]),
            group_dict={"is_organization": True, "title": org["title"]},
            role="editor",
        )
        assert "key=" in body
        for secret in ("janedoe", "Secret Org Ltd", "Editor", "editor"):
            assert secret not in body


class TestExpiryHelpers:
    @pytest.mark.parametrize("stored", [None, "", "abc", "abc.", "abc.notanumber"])
    def test_malformed_keys_count_as_expired(self, stored):
        assert reset_key.is_expired(stored)

    def test_boundary(self):
        assert not reset_key.is_expired("k.1000", now=999)
        assert reset_key.is_expired("k.1000", now=1000)
