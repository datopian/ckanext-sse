"""The Daily Report admin page is for sysadmins only."""

import pytest

from ckan.tests import factories

PASSWORD = "quixotic wobble lantern"


@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestDailyReportPage:
    def test_sysadmin_can_open_it(self, app):
        admin = factories.Sysadmin(password=PASSWORD)
        response = app.get(
            "/ckan-admin/daily-report",
            headers={"Authorization": factories.APIToken(user=admin["name"])["token"]},
        )
        assert response.status_code == 200
        assert "Daily Report" in response.get_data(as_text=True)

    def test_normal_user_is_refused(self, app):
        user = factories.User(password=PASSWORD)
        response = app.get(
            "/ckan-admin/daily-report",
            headers={"Authorization": factories.APIToken(user=user["name"])["token"]},
        )
        assert response.status_code == 403

    def test_anonymous_is_refused(self, app):
        response = app.get("/ckan-admin/daily-report", follow_redirects=False)
        assert response.status_code in (302, 401, 403)


class _FakeResponse:
    def __init__(self, payload, ok=True):
        self._payload, self._ok = payload, ok

    def raise_for_status(self):
        if not self._ok:
            raise RuntimeError("boom")

    def json(self):
        return self._payload


@pytest.mark.usefixtures("with_plugins", "sse_tables")
class TestDailyReportCommits:
    def _get(self, app):
        admin = factories.Sysadmin(password=PASSWORD)
        return app.get(
            "/ckan-admin/daily-report",
            headers={"Authorization": factories.APIToken(user=admin["name"])["token"]},
        )

    def test_commits_of_the_content_repo_are_listed(self, app, monkeypatch):
        import ckanext.sse.blueprints.admin as admin_bp

        payload = [
            {"html_url": "https://github.com/o/r/commit/b", "commit": {
                "message": "second change\n\nbody", "author": {
                    "name": "Sam", "date": "2026-11-26T15:30:00Z"}}},
            {"html_url": "https://github.com/o/r/commit/a", "commit": {
                "message": "first change", "author": {
                    "name": "Jane", "date": "2026-11-26T09:05:00Z"}}},
        ]
        monkeypatch.setattr(admin_bp.requests, "get", lambda *a, **k: _FakeResponse(payload))
        html = self._get(app).get_data(as_text=True)
        assert "first change" in html and "second change" in html
        assert "https://github.com/o/r/commit/a" in html
        assert "body" not in html.split("second change")[1][:40]
        assert html.index("first change") < html.index("second change")

    def test_page_still_loads_when_github_fails(self, app, monkeypatch):
        import ckanext.sse.blueprints.admin as admin_bp

        monkeypatch.setattr(admin_bp.requests, "get",
                            lambda *a, **k: _FakeResponse([], ok=False))
        response = self._get(app)
        assert response.status_code == 200
        assert "could not be loaded" in response.get_data(as_text=True)
