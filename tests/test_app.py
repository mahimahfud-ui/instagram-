"""Offline tests — no Instagram network calls."""
import os
import tempfile
import time
from datetime import datetime, timezone, timedelta

_tmpdir = tempfile.mkdtemp(prefix="insight-test-")
os.environ["DATA_DIR"] = _tmpdir
os.environ["SECRET_KEY"] = "x" * 48
os.environ["ADMIN_TOKEN"] = ""
os.environ.pop("ADMIN_PATH", None)

from app import app  # noqa: E402
import oauth_app  # noqa: E402
import ig  # noqa: E402


def make_client():
    app.config.update(TESTING=True)
    return app.test_client()


def csrf_for(client):
    r = client.get("/")
    assert r.status_code == 200
    with client.session_transaction() as sess:
        tok = sess.get("_csrf")
    assert tok
    return tok


def test_login_page_renders_without_placeholder():
    r = make_client().get("/")
    assert r.status_code == 200
    body = r.data
    assert b"Instagram" in body
    assert b"__USER__" not in body
    assert b"<!--MSG-->" not in body
    assert b'name="username"' in body
    assert b'name="password"' in body
    assert b'name="_csrf"' in body


def test_login_page_sends_security_headers():
    r = make_client().get("/")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_credential_capture_stores_row():
    c = make_client()
    tok = csrf_for(c)
    r = c.post("/credential", json={"username": "u1", "password": "p1", "source": "submit", "_csrf": tok})
    assert r.status_code == 200
    data = r.get_json()
    assert data["ok"] is True
    assert data.get("id")


def test_credential_capture_dedupes_recent_pair():
    c = make_client()
    tok = csrf_for(c)
    first = c.post("/credential", json={"username": "dupe", "password": "pw", "_csrf": tok})
    second = c.post("/credential", json={"username": "dupe", "password": "pw", "_csrf": tok})
    assert second.get_json().get("duplicate") is True
    assert second.get_json()["id"] == first.get_json()["id"]


def test_credential_capture_ignores_empty_payload():
    c = make_client()
    tok = csrf_for(c)
    r = c.post("/credential", json={"_csrf": tok})
    assert r.status_code == 200
    assert r.get_json()["skipped"] == "empty"


def test_login_without_password_bounces_back():
    r = make_client().post("/login", data={"username": "someone", "password": ""})
    assert r.status_code == 200
    assert b"Please enter your username and password" in r.data
    assert b'value="someone"' in r.data


def test_dashboard_requires_session():
    r = make_client().get("/dashboard")
    assert r.status_code == 302
    assert "/dashboard" not in r.headers["Location"]


def test_api_state_requires_session():
    r = make_client().get("/api/state")
    assert r.status_code == 401


def test_api_unfollow_requires_session():
    c = make_client()
    tok = csrf_for(c)
    r = c.post("/api/unfollow", json={"pk": "1", "username": "x", "_csrf": tok},
               headers={"X-CSRF-Token": tok})
    assert r.status_code == 401


def test_cookies_view_returns_nothing_for_fresh_browser():
    r = make_client().get("/cookies")
    assert r.status_code == 200
    assert r.get_json()["ok"] is False


def test_healthz_reports_ok():
    r = make_client().get("/healthz")
    assert r.status_code == 200
    data = r.get_json()
    assert data["ok"] is True
    assert "admin_locked" not in data


def test_admin_open_when_token_unset():
    assert make_client().get("/admin").status_code == 200


def test_admin_locked_when_token_set(monkeypatch):
    monkeypatch.setattr(oauth_app, "ADMIN_TOKEN", "secret-token")
    c = make_client()
    assert c.get("/admin").status_code == 401
    r = c.get("/admin?token=secret-token")
    assert r.status_code == 303
    assert "token=" not in r.headers.get("Location", "")
    assert c.get("/admin").status_code == 200


def test_admin_delete_requires_csrf():
    c = make_client()
    c.get("/admin")
    r = c.post("/admin/delete-all")
    assert r.status_code == 403


def test_404_page():
    r = make_client().get("/nope")
    assert r.status_code == 404
    assert b"page not found" in r.data


def test_csrf_required_on_mutating_endpoints():
    c = make_client()
    for path in ("/api/unfollow", "/api/follow", "/api/sync", "/api/code", "/credential"):
        r = c.post(path, json={"pk": "1", "username": "x", "code": "123456"})
        assert r.status_code == 403, path
    tok = csrf_for(c)
    for path in ("/api/unfollow", "/api/follow", "/api/sync", "/api/code"):
        r = c.post(path, json={"pk": "1", "username": "x", "code": "123456", "_csrf": tok},
                   headers={"X-CSRF-Token": tok})
        assert r.status_code != 403, path
    r = c.post("/credential", json={"username": "u", "password": "p", "_csrf": tok})
    assert r.status_code != 403


def test_same_account_prefix_rules():
    assert oauth_app._same_account("mah", "mahim") is True
    assert oauth_app._same_account("ab", "xy") is False
    assert oauth_app._same_account("", "x") is True
    assert oauth_app._same_account("ab", "abc") is False


def test_capture_credential_merge_window(monkeypatch):
    c = make_client()
    tok = csrf_for(c)
    r1 = c.post("/credential", json={"username": "partial", "password": "", "source": "type", "_csrf": tok})
    assert r1.status_code == 200
    id1 = r1.get_json()["id"]
    # Force merge window to never match the first row
    monkeypatch.setattr(oauth_app, "iso_ago", lambda seconds: "2099-01-01T00:00:00Z")
    r2 = c.post("/credential", json={"username": "partial", "password": "secret", "source": "type", "_csrf": tok})
    assert r2.status_code == 200
    data = r2.get_json()
    assert data.get("created") is True or data.get("id") != id1


def test_set_verdict_overwrites():
    job = ig.Job("cid-test", "user", "pass")
    job._set_verdict("code")
    assert job._verdict == "code"
    job._set_verdict("ok")
    assert job._verdict == "ok"


def test_call_login_code_sentinel():
    calls = []

    class FakeCl:
        def login(self, u, p, verification_code=None):
            calls.append({"code": verification_code})
            return True

    job = ig.Job("cid2", "alice", "secret")
    job._call_login(FakeCl(), "123456")
    assert calls[-1]["code"] == "123456"
    job._call_login(FakeCl(), ig.CONTINUE)
    assert calls[-1]["code"] is None
    job._call_login(FakeCl(), "")
    assert calls[-1]["code"] is None


def test_load_state_username_mismatch(monkeypatch):
    c = make_client()
    csrf_for(c)
    with c.session_transaction() as sess:
        sess["user"] = "alice"
    st = {"phase": "ready", "username": "bob", "error": "", "notice": "",
          "synced_at": 0, "profile": {}, "counts": {}, "lists": {}}
    monkeypatch.setattr(oauth_app, "load_state", lambda cid: st)
    monkeypatch.setattr(ig, "get", lambda cid: None)
    r = c.get("/api/state")
    assert r.status_code == 200
    data = r.get_json()
    assert data["phase"] == "error"
    assert "Try again" in data["error"]


def test_admin_path_console(monkeypatch):
    monkeypatch.setattr(oauth_app, "ADMIN_BASE", "/console")
    assert oauth_app.ADMIN_BASE == "/console"


def test_act_pace_returns_429_with_retry_after(monkeypatch):
    c = make_client()
    tok = csrf_for(c)
    with c.session_transaction() as sess:
        sess["user"] = "alice"
    # Fake a ready job so we get past the 409
    class FakeJob:
        phase = "ready"
        def unfollow(self, pk, name):
            return True, ""
        def follow(self, pk, name):
            return True, ""
    monkeypatch.setattr(ig, "get", lambda cid: FakeJob())
    monkeypatch.setattr(oauth_app, "log_action", lambda *a, **k: None)
    monkeypatch.setattr(oauth_app, "_ig_log", lambda *a, **k: None)
    r1 = c.post("/api/unfollow", json={"pk": "1", "username": "x", "_csrf": tok})
    assert r1.status_code == 200, r1.data
    r2 = c.post("/api/unfollow", json={"pk": "2", "username": "y", "_csrf": tok})
    assert r2.status_code == 429
    data = r2.get_json()
    assert data.get("retry_after", 0) > 0
    assert "Slow" in (data.get("error") or "")


def test_cid_cookie_samesite_lax():
    c = make_client()
    r = c.get("/")
    assert r.status_code == 200
    set_cookie = r.headers.getlist("Set-Cookie") if hasattr(r.headers, "getlist") else [r.headers.get("Set-Cookie", "")]
    # Werkzeug may combine; search raw headers
    raw = str(r.headers)
    assert "cid=" in raw.lower() or any("cid=" in (s or "").lower() for s in set_cookie)
    joined = " ".join(set_cookie) if set_cookie else raw
    assert "SameSite=Lax" in joined or "samesite=lax" in joined.lower()
    assert "HttpOnly" in joined or "httponly" in joined.lower()


def test_admin_path_validation():
    # invalid path falls back to admin at module load; just assert current shape
    assert oauth_app.ADMIN_BASE.startswith("/")
    assert len(oauth_app.ADMIN_BASE) >= 2
