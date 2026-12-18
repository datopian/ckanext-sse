"""user_login: the account the decoupled frontend signs a user into."""

import pytest

import ckan.model as model
from ckan.tests import factories, helpers

pytestmark = pytest.mark.usefixtures("clean_db", "sse_tables", "with_plugins", "client_secret")

SECRET = "frontend-secret"
PASSWORD = "Tr0mb0ne-Yak!79-quartz"


@pytest.fixture
def client_secret(monkeypatch):
    monkeypatch.setenv("CKANEXT__SSE__CLIENT_AUTH_SECRET", SECRET)


def login(email, name="Someone"):
    return helpers.call_action("user_login", email=email, name=name,
                               client_secret=SECRET)


def test_new_user_gets_an_account_and_token():
    result = login("david@example.com")
    assert result["name"] == "david"
    assert result["frontend_token"]


def test_taken_name_gets_a_suffix():
    factories.User(name="david", email="david@other.example", password=PASSWORD)
    result = login("david@example.com")
    assert result["name"] == "david_2"
    assert result["frontend_token"]
    assert model.User.get("david_2").email == "david@example.com"


def test_suffixes_skip_taken_names():
    factories.User(name="david", email="david@one.example", password=PASSWORD)
    factories.User(name="david_2", email="david@two.example", password=PASSWORD)
    assert login("david@example.com")["name"] == "david_3"


def test_existing_account_is_reused():
    first = login("david@example.com")
    again = login("DAVID@example.com")
    assert again["id"] == first["id"]
    assert again["name"] == "david"


@pytest.mark.parametrize("email, expected", [
    ("david.smith+data@example.com", "david_smith_data"),
    ("o'brien@example.com", "o_brien"),
    ("a@example.com", "a_user"),
    ("_@example.com", "user"),
    ("new@example.com", "new_2"),
    ("search@example.com", "search_2"),
])
def test_name_is_valid_for_any_local_part(email, expected):
    result = login(email)
    assert result["name"] == expected
    assert result["frontend_token"]


def test_long_local_part_still_fits_with_a_suffix():
    local = "x" * 120
    factories.User(name="x" * 90, email="x@other.example", password=PASSWORD)
    result = login(local + "@example.com")
    assert result["name"] == "x" * 90 + "_2"
    assert result["frontend_token"]
