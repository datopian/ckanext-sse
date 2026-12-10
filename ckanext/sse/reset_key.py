"""Time-limited password reset and invite links (SC-8 / IA-5, issue 365 row 9).

CKAN 2.10 stores a random ``reset_key`` on the user and treats the emailed link
as valid until it is used or replaced, however long that takes. The key is
already random, single-use (CKAN writes a fresh key after a successful reset)
and replaced on every new request, so the only missing property is a lifetime.

The expiry time is written into the stored key itself (``<random>.<epoch>``).
That avoids a new database column and migration, and the time cannot be
altered by whoever holds the link because the link must equal the stored
value, expiry included.

Two CKAN code paths accept a key and both must enforce the limit:

* ``mailer.verify_reset_link`` gates the reset form (GET and POST).
* ``user_update`` authorisation accepts a matching ``reset_key`` posted
  straight to the API, without going through the form. Left alone, an expired
  link would still change the password through the API, so it is chained too.

Keys issued before this was installed have no expiry and are treated as
expired; the user asks for a new link. The lifetime is
``ckanext.sse.reset_key_ttl_minutes`` (env ``CKANEXT__SSE__RESET_KEY_TTL_MINUTES``),
60 by default. It applies to invite links as well, since CKAN builds those
from the same key; an invitee whose link has lapsed uses "forgot password".
"""

import functools
import logging
import time

import ckan.lib.mailer as mailer
import ckan.logic.auth as logic_auth
import ckan.plugins.toolkit as tk

log = logging.getLogger(__name__)

CONFIG_KEY = "ckanext.sse.reset_key_ttl_minutes"
DEFAULT_TTL_MINUTES = 60


def ttl_minutes():
    """Configured lifetime in minutes; a bad or non-positive value falls back."""
    raw = tk.config.get(CONFIG_KEY)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_TTL_MINUTES
    return value if value > 0 else DEFAULT_TTL_MINUTES


def expires_at(stored_key):
    """Epoch seconds a stored key stops working, or None if it carries none."""
    if not stored_key or "." not in stored_key:
        return None
    try:
        return int(stored_key.rpartition(".")[2])
    except ValueError:
        return None


def is_expired(stored_key, now=None):
    expiry = expires_at(stored_key)
    if expiry is None:
        return True
    return (time.time() if now is None else now) >= expiry


def install():
    """Wrap the CKAN mailer once (idempotent)."""
    if getattr(mailer.make_key, "_sse_reset_key", False):
        return

    original_make_key = mailer.make_key
    original_verify = mailer.verify_reset_link

    @functools.wraps(original_make_key)
    def make_key():
        return "%s.%d" % (original_make_key(), int(time.time()) + ttl_minutes() * 60)

    @functools.wraps(original_verify)
    def verify_reset_link(user, key):
        if not original_verify(user, key):
            return False
        if is_expired(user.reset_key):
            log.info("Rejected expired reset link for user %s", user.name)
            return False
        return True

    make_key._sse_reset_key = True
    mailer.make_key = make_key
    mailer.verify_reset_link = verify_reset_link


@tk.chained_auth_function
@tk.auth_allow_anonymous_access
def user_update(next_auth, context, data_dict):
    """Ignore a posted ``reset_key`` once it has expired.

    Dropping the key (instead of refusing outright) hands the request back to
    CKAN's normal rules: an anonymous caller is refused, a signed-in user
    editing their own account still works.
    """
    if "reset_key" in data_dict:
        try:
            user_obj = logic_auth.get_user_object(context, data_dict)
        except tk.ObjectNotFound:
            user_obj = None
        if user_obj is not None and is_expired(user_obj.reset_key):
            data_dict = {k: v for k, v in data_dict.items() if k != "reset_key"}
    return next_auth(context, data_dict)
