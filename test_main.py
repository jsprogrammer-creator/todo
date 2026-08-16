# Runnable check — no framework, no deps.
# python test_main.py, exit 0 = pass.
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

os.environ["JWT_SECRET"] = "test-secret-" + "x" * 22
os.environ["AUTH_RATE_LIMIT"] = "100"
os.environ["TELEGRAM_BOT_SECRET"] = "test-telegram-secret"

from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import main
from main import app, check_deadline, iso_naive, parse_dt
from fastapi import HTTPException


def register_auth(client, username: str) -> tuple[dict[str, str], int]:
    response = client.post("/api/register", json={"username": username, "password": "abc123"})
    assert response.status_code == 200, response.text
    assert "token" not in response.json(), response.json()
    session = client.cookies.get(main.AUTH_COOKIE)
    csrf = response.json()["csrf_token"]
    assert session and csrf
    return ({"Cookie": f"{main.AUTH_COOKIE}={session}; {main.CSRF_COOKIE}={csrf}", "X-CSRF-Token": csrf}, main.decode_token(session)["uid"])


def test_parse_dt_keeps_the_instant():
    naive = parse_dt("2026-08-20T12:00:00")
    assert naive == datetime(2026, 8, 20, 12, 0, tzinfo=timezone.utc), naive
    aware = parse_dt("2026-08-20T15:00:00+03:00")
    assert aware == datetime(2026, 8, 20, 12, 0, tzinfo=timezone.utc), aware


def test_iso_naive_matches_stored_shape():
    out = iso_naive(datetime(2026, 8, 20, 12, 0, tzinfo=timezone.utc))
    assert out == "2026-08-20T12:00:00", out
    assert "+" not in out and not out.endswith("Z"), out
    assert not ("2026-08-20T12:00:00" <= "2026-08-20T11:00:00+00:00")
    assert iso_naive(datetime(2026, 8, 20, 15, 0, tzinfo=timezone(timedelta(hours=3)))) == "2026-08-20T12:00:00"


def test_check_deadline_enforces_the_floor():
    soon = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    ok = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
    for bad in (soon, "not-a-date"):
        try:
            check_deadline(bad)
            raise AssertionError(f"should have rejected {bad!r}")
        except HTTPException as e:
            assert e.status_code == 400, e.status_code
    assert check_deadline(ok) == iso_naive(parse_dt(ok))


def test_health_and_security_headers():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app) as c:
        response = c.get("/health")
        assert response.status_code == 200, response.text
        assert response.json() == {"status": "ok"}
        assert response.headers["content-security-policy"] == (
            "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
            "object-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'"
        )
        assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"


def test_api_flow():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app) as c:
        guest = {"X-Guest-Id": "00000000-0000-4000-8000-000000000001"}

        # Server-side validation
        for payload, expected in (
            ({"username": "1bad", "password": "abc123"}, 400),
            ({"username": "gooduser", "password": "короткий"}, 400),
            ({"username": "ab", "password": "abcdef"}, 422),  # pydantic min_length
        ):
            r = c.post("/api/register", json=payload)
            assert r.status_code == expected, (payload, r.status_code, r.text)

        # Guest works, cannot set deadline
        far = (datetime.now(timezone.utc) + timedelta(days=5)).replace(microsecond=0)
        r = c.post("/api/tasks", json={"title": "guest task"}, headers=guest)
        assert r.status_code == 200, r.text
        tid = r.json()["task"]["id"]
        assert c.post("/api/tasks", json={"title": "x", "deadline": iso_naive(far)},
                      headers=guest).status_code == 400
        # Guest can't add notifications
        assert c.post("/api/notifications", json={"task_id": tid, "notify_before_hours": 24},
                      headers=guest).status_code == 400

        # PATCH partial — omitting title preserves it
        r = c.patch(f"/api/tasks/{tid}", json={"description": "only desc"}, headers=guest)
        assert r.status_code == 200, r.text
        assert r.json()["task"]["title"] == "guest task", r.json()
        assert r.json()["task"]["description"] == "only desc"

        # Unknown task = 404, other guest's task = invisible
        assert c.delete("/api/tasks/99999", headers=guest).status_code == 404
        assert c.patch(f"/api/tasks/{tid}", json={"title": "hijack"},
                       headers={"X-Guest-Id": "00000000-0000-4000-8000-000000000002"}).status_code == 404
        assert c.get("/api/tasks", headers={"X-Guest-Id": "00000000-0000-4000-8000-000000000002"}).json()["tasks"] == []

        # No credentials = 401
        assert c.get("/api/tasks").status_code == 401

        # Config endpoint returns the deadline floor (single source of truth)
        cfgres = c.get("/api/config").json()
        assert cfgres["min_deadline_hours"] == main.MIN_DEADLINE_HOURS

        # Invalid session -> 401, NOT silent guest fallback. Bearer tokens are ignored.
        assert c.get("/api/tasks", headers={"Authorization": "Bearer garbage"}).status_code == 401
        exp_tok = main.make_token(999999)  # user id that doesn't exist
        assert c.get("/api/tasks", headers={"Cookie": f"{main.AUTH_COOKIE}={exp_tok}"}).status_code == 401

        # Register gets an HttpOnly cookie and CSRF token, never a JSON JWT.
        auth, uid = register_auth(c, "gooduser")
        assert c.post("/api/tasks", json={"title": "csrf"}, headers={"Cookie": auth["Cookie"]}).status_code == 403
        assert c.post("/api/tasks", json={"title": "csrf"}, headers={**auth, "X-CSRF-Token": "wrong"}).status_code == 403

        # Duplicate username rejected
        r = c.post("/api/register", json={"username": "gooduser", "password": "another1"})
        assert r.status_code == 400, r.text

        # User: deadline + notification round-trip
        r = c.post("/api/tasks", json={"title": "real task", "deadline": iso_naive(far)}, headers=auth)
        assert r.status_code == 200, r.text
        rid = r.json()["task"]["id"]

        # Today filter excludes deadline 5 days out
        assert [t["id"] for t in c.get("/api/tasks?filter=today", headers=auth).json()["tasks"]] == []
        assert rid in [t["id"] for t in c.get("/api/tasks?filter=7d", headers=auth).json()["tasks"]]

        assert c.post("/api/notifications", json={"task_id": rid, "notify_before_hours": 24},
                      headers=auth).status_code == 200
        # Interval whose fire time already passed is rejected
        assert c.post("/api/notifications", json={"task_id": rid, "notify_before_hours": 8000},
                      headers=auth).status_code == 400
        assert c.put("/api/theme", json={"theme": "purple"}, headers=auth).status_code == 422

        # Login
        assert c.post("/api/login", json={"username": "gooduser", "password": "abc123"}).status_code == 200
        assert c.post("/api/login", json={"username": "gooduser", "password": "wrong"}).status_code == 401

        # Due notifications endpoint
        r = c.get("/api/due-notifications", headers=auth)
        assert r.status_code == 200, r.text
        assert r.json()["due"] == []  # nothing due yet

        # Notifications cannot be added to a COMPLETED task
        c.post(f"/api/tasks/{rid}/toggle", headers=auth)  # complete it
        assert c.post("/api/notifications", json={"task_id": rid, "notify_before_hours": 24},
                      headers=auth).status_code == 400
        c.post(f"/api/tasks/{rid}/toggle", headers=auth)  # reactivate so later tests see an active task

        # One notification per interval: second add of same (task,hours) dedupes
        notif1 = c.post("/api/notifications", json={"task_id": rid, "notify_before_hours": 6}, headers=auth).json()
        notif2 = c.post("/api/notifications", json={"task_id": rid, "notify_before_hours": 6}, headers=auth).json()
        assert notif1.get("created") is True, notif1
        assert notif2.get("created") is False, notif2
        ncount = [n for n in c.get("/api/notifications", headers=auth).json()["notifications"]
                  if n["task_id"] == rid and n["notify_before_hours"] == 6]
        assert len(ncount) == 1, ncount

        # 'All' tab shows BOTH active and completed tasks, active first
        c.post(f"/api/tasks/{rid}/toggle", headers=auth)  # complete 'real task'
        all_ids = [t["id"] for t in c.get("/api/tasks", headers=auth).json()["tasks"]]
        assert rid in all_ids  # completed task still visible in 'All'
        # order: completed ones come after active ones
        comp = [t["id"] for t in c.get("/api/tasks", headers=auth).json()["tasks"] if t["completed"]]
        uncomp = [t["id"] for t in c.get("/api/tasks", headers=auth).json()["tasks"] if not t["completed"]]
        assert all(all_ids.index(a) < all_ids.index(b) for a in uncomp for b in comp)
        # completed filter still works (only this task is done)
        assert [t["id"] for t in c.get("/api/tasks?filter=completed", headers=auth).json()["tasks"]] == [rid]

        # overdue: a task with a past deadline triggers an overdue alert ONCE
        import aiosqlite, asyncio
        past = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(microsecond=0)
        # insert a task with a past deadline directly (API rejects past deadlines)
        async def _seed():
            db = await aiosqlite.connect(main.DB_PATH)
            await db.execute(
                "INSERT INTO tasks (owner_id, title, deadline, overdue_notified) VALUES (?,?,?,0)",
                (str(uid), "overdue seed", iso_naive(past)),
            )
            await db.commit()
            await db.close()
        asyncio.new_event_loop().run_until_complete(_seed())
        r1 = c.get("/api/due-notifications", headers=auth).json()["due"]
        overdue1 = [d for d in r1 if d.get("status") == "overdue" and d["title"] == "overdue seed"]
        assert overdue1, r1
        # second call: same overdue must NOT fire again (dedupe via overdue_notified)
        r2 = c.get("/api/due-notifications", headers=auth).json()["due"]
        overdue2 = [d for d in r2 if d.get("status") == "overdue" and d["title"] == "overdue seed"]
        assert not overdue2, r2


def test_regressions():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        guest = {"X-Guest-Id": "00000000-0000-4000-8000-000000000003"}
        assert c.post("/api/tasks", json={"title": "   "}, headers=guest).status_code == 422
        assert c.post("/api/register", json={"username": "longpass", "password": "a" * 73}).status_code == 422

        auth, _ = register_auth(c, "notifybug")
        assert c.post("/api/login", json={"username": "notifybug", "password": "a" * 73}).status_code == 422
        task = c.post("/api/tasks", headers=auth, json={"title": "reminder", "deadline": iso_naive(datetime.now(timezone.utc) + timedelta(days=2))}).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={"task_id": task["id"], "notify_before_hours": 24}).status_code == 200
        import sqlite3
        db = sqlite3.connect(main.DB_PATH)
        db.execute("UPDATE tasks SET deadline=? WHERE id=?", (iso_naive(datetime.now(timezone.utc) + timedelta(hours=1)), task["id"]))
        db.commit(); db.close()
        due = c.get("/api/due-notifications", headers=auth).json()["due"]
        assert due
        reminder_ids = [item["id"] for item in due if item["id"]]
        assert c.post("/api/due-notifications/ack", headers=auth, json={"ids": reminder_ids}).status_code == 200
        assert not c.get("/api/due-notifications", headers=auth).json()["due"]

        db = sqlite3.connect(main.DB_PATH)
        db.execute("UPDATE tasks SET deadline=?, overdue_notified=1 WHERE id=?", (iso_naive(datetime.now(timezone.utc) - timedelta(hours=1)), task["id"]))
        db.commit(); db.close()
        assert c.patch(f"/api/tasks/{task['id']}", headers=auth, json={"deadline": iso_naive(datetime.now(timezone.utc) + timedelta(days=3))}).status_code == 200
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT overdue_notified FROM tasks WHERE id=?", (task["id"],)).fetchone()[0] == 0
        db.close()


def test_critical_regressions():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        # bcrypt accepts max 72 bytes, not 72 Unicode characters.
        c.post("/api/register", json={"username": "loginuser", "password": "abc123"})
        r = c.post("/api/login", json={"username": "loginuser", "password": "д" * 72})
        assert r.status_code == 422, r.text

        auth, _ = register_auth(c, "overdueuser")
        task = c.post("/api/tasks", headers=auth, json={
            "title": "reminder", "deadline": iso_naive(datetime.now(timezone.utc) + timedelta(days=2))
        }).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={
            "task_id": task["id"], "notify_before_hours": 24
        }).status_code == 200
        import sqlite3
        db = sqlite3.connect(main.DB_PATH)
        db.execute("UPDATE tasks SET deadline=? WHERE id=?", (
            iso_naive(datetime.now(timezone.utc) - timedelta(hours=1)), task["id"]
        ))
        db.commit(); db.close()
        due = c.get("/api/due-notifications", headers=auth).json()["due"]
        assert {item["status"] for item in due} == {"reminder", "overdue"}, due

    html = open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8").read()
    assert "const escAttr =" in html
    assert "value=\"\' + escAttr(t.title)" in html


def test_logical_regressions():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, uid = register_auth(c, "logicuser")
        import sqlite3
        old = iso_naive(datetime.now(timezone.utc) - timedelta(days=30))
        db = sqlite3.connect(main.DB_PATH)
        db.execute("INSERT INTO tasks (owner_id, title, deadline) VALUES (?,?,?)", (str(uid), "old", old))
        db.commit(); db.close()
        assert not c.get("/api/tasks?filter=today", headers=auth).json()["tasks"]
        assert not c.get("/api/tasks?filter=1d", headers=auth).json()["tasks"]
        assert c.get("/api/tasks?filter=nope", headers=auth).status_code == 400
        assert c.patch("/api/tasks/1", headers=auth, json={"title": None}).status_code == 422

        dl = iso_naive(datetime.now(timezone.utc) + timedelta(days=2))
        task = c.post("/api/tasks", headers=auth, json={"title": "notify", "deadline": dl}).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={"task_id": task["id"], "notify_before_hours": 24}).status_code == 200
        assert c.post(f"/api/tasks/{task['id']}/toggle", headers=auth).status_code == 200
        assert not c.get("/api/notifications", headers=auth).json()["notifications"]

        # Clearing deadline removes now-impossible reminders.
        task = c.post("/api/tasks", headers=auth, json={"title": "clear deadline", "deadline": dl}).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={"task_id": task["id"], "notify_before_hours": 24}).status_code == 200
        assert c.patch(f"/api/tasks/{task['id']}", headers=auth, json={"deadline": None}).status_code == 200
        assert not [n for n in c.get("/api/notifications", headers=auth).json()["notifications"] if n["task_id"] == task["id"]]

        # Empty and malformed timezone must be client errors, never 500.
        assert c.get("/api/tasks?filter=today&tz=", headers=auth).status_code == 400
        assert c.get("/api/tasks?filter=today&tz=../../etc/passwd", headers=auth).status_code == 400

        # Usernames have one identity regardless of case.
        assert c.post("/api/register", json={"username": "CaseUser", "password": "abc123"}).status_code == 200
        assert c.post("/api/register", json={"username": "caseuser", "password": "abc123"}).status_code == 400

        # Reopening an overdue completed task makes its overdue alert eligible again.
        import sqlite3
        old = iso_naive(datetime.now(timezone.utc) - timedelta(hours=1))
        db = sqlite3.connect(main.DB_PATH)
        cur = db.execute("INSERT INTO tasks (owner_id, title, deadline, overdue_notified) VALUES (?,?,?,1)", (str(uid), "reopen overdue", old))
        db.commit(); overdue_id = cur.lastrowid; db.close()
        assert c.post(f"/api/tasks/{overdue_id}/toggle", headers=auth).status_code == 200
        assert c.post(f"/api/tasks/{overdue_id}/toggle", headers=auth).status_code == 200
        assert any(item["task_id"] == overdue_id and item["status"] == "overdue" for item in c.get("/api/due-notifications", headers=auth).json()["due"])

    html = open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8").read()
    assert "state.currentPage = view;" in html
    assert "encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone)" in html


def test_minor_regressions():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        assert c.put("/api/theme", headers={"X-Guest-Id": "00000000-0000-4000-8000-000000000004"}, json={"theme": "dark"}).status_code == 400

    html = open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8").read()
    assert "cfg.min_deadline_hours + ' часов" in html
    assert "item.classList.remove('removing')" in html
    assert "state.filter = 'all';" in html
    assert "Для работы Todo включите JavaScript." in html
    assert "localStorage.removeItem('todo_guest_id');" in html
    assert "downloadAttachment" in html
    assert "Authorization" not in html
    assert "X-CSRF-Token" in html
    assert "window.open(url, '_blank');" in html
    assert "a.download=filename;" in html
    # MIME allowlist: pdf/text/html no longer open inline (active content on origin was an XSS vector)
    assert "application\\/pdf" not in html
    assert "text\\/|" not in html
    assert "blob.type === 'image/png'" in html
    assert "pollNotifications();" in html
    assert "showAuthSuccess" not in html


def test_remaining_fixes():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, uid = register_auth(c, "secureuser")
        # Today means remaining part of local calendar day, like N-day filters.
        import sqlite3
        db = sqlite3.connect(main.DB_PATH)
        db.execute("INSERT INTO tasks (owner_id, title, deadline) VALUES (?,?,?)", (
            str(uid), "past today", iso_naive(datetime.now(timezone.utc) - timedelta(hours=1))))
        db.commit(); db.close()
        assert not c.get("/api/tasks?filter=today&tz=UTC", headers=auth).json()["tasks"]

        future = iso_naive(datetime.now(timezone.utc) + timedelta(days=5))
        task = c.post("/api/tasks", headers=auth, json={"title": "move", "deadline": future}).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={"task_id": task["id"], "notify_before_hours": 72}).status_code == 200
        nearer = iso_naive(datetime.now(timezone.utc) + timedelta(hours=24))
        assert c.patch(f"/api/tasks/{task['id']}", headers=auth, json={"deadline": nearer}).status_code == 200
        assert not [n for n in c.get("/api/notifications", headers=auth).json()["notifications"] if n["task_id"] == task["id"]]

        # Password change revokes old session, accepts new password only.
        assert c.put("/api/password", headers=auth, json={"current_password": "abc123", "new_password": "def456"}).status_code == 200
        assert c.get("/api/tasks", headers=auth).status_code == 401
        assert c.post("/api/login", json={"username": "secureuser", "password": "abc123"}).status_code == 401
        assert c.post("/api/login", json={"username": "secureuser", "password": "def456"}).status_code == 200

    db = sqlite3.connect(main.DB_PATH)
    indexes = {r[1] for r in db.execute("PRAGMA index_list(tasks)")}
    assert "idx_tasks_owner_deadline" in indexes
    assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    db.close()


def test_task_notes():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, _ = register_auth(c, "noteuser")
        task = c.post("/api/tasks", headers=auth, json={"title": "with note"}).json()["task"]
        assert c.get(f"/api/tasks/{task['id']}/note", headers=auth).json()["note"] == ""
        drawing = "data:image/png;base64,iVBORw0KGgo="
        assert c.put(f"/api/tasks/{task['id']}/note", headers=auth, json={"note": "test note", "drawing": drawing}).status_code == 200
        saved = c.get(f"/api/tasks/{task['id']}/note", headers=auth).json()
        assert saved["note"] == "test note" and saved["drawing"] == drawing
        uploaded = c.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={"filename": "a.txt", "content_type": "text/plain", "data": "aGVsbG8="})
        assert uploaded.status_code == 200, uploaded.text
        attachment_id = uploaded.json()["id"]
        assert c.get(f"/api/tasks/{task['id']}/attachments", headers=auth).json()["attachments"][0]["id"] == attachment_id
        assert c.get(f"/api/attachments/{attachment_id}", headers=auth).content == b"hello"
        assert c.delete(f"/api/tasks/{task['id']}", headers=auth).status_code == 200
        import sqlite3
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT count(*) FROM task_notes").fetchone()[0] == 0
        db.close()


def test_cookie_session_lifecycle():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        registered = c.post("/api/register", json={"username": "cookieuser", "password": "abc123"})
        assert registered.status_code == 200, registered.text
        cookies = registered.headers.get_list("set-cookie")
        assert any(f"{main.AUTH_COOKIE}=" in value and "HttpOnly" in value and "Secure" not in value and "SameSite=lax" in value for value in cookies), cookies
        assert any(f"{main.CSRF_COOKIE}=" in value and "HttpOnly" not in value and "Secure" not in value and "SameSite=lax" in value for value in cookies), cookies

        csrf = registered.json()["csrf_token"]
        assert c.get("/api/session").json()["username"] == "cookieuser"
        logout = c.post("/api/logout", headers={"X-CSRF-Token": csrf})
        assert logout.status_code == 200, logout.text
        assert len(logout.headers.get_list("set-cookie")) == 2
        assert c.get("/api/session").status_code == 401

    with TestClient(app, base_url="https://testserver") as c:
        logged_in = c.post("/api/login", json={"username": "cookieuser", "password": "abc123"})
        assert logged_in.status_code == 200, logged_in.text
        assert all("Secure" in value for value in logged_in.headers.get_list("set-cookie"))
        assert c.get("/api/session").status_code == 200


def test_attachment_quota_is_atomic():
    import sqlite3

    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    old_max = main.ATTACHMENT_MAX_COUNT
    main.ATTACHMENT_MAX_COUNT = 1
    try:
        with TestClient(app, raise_server_exceptions=False) as c:
            auth, _ = register_auth(c, "quotauser")
            task = c.post("/api/tasks", headers=auth, json={"title": "quota"}).json()["task"]
        barrier = Barrier(2)

        def upload(number: int):
            with TestClient(app, raise_server_exceptions=False) as client:
                barrier.wait()
                return client.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={
                    "filename": f"{number}.txt", "content_type": "text/plain", "data": "YQ=="
                })

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(upload, range(2)))
        assert sorted(response.status_code for response in responses) == [200, 400], [response.text for response in responses]
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT COUNT(*) FROM task_attachments").fetchone()[0] == 1
        db.close()
    finally:
        main.ATTACHMENT_MAX_COUNT = old_max


def test_telegram_linking():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, _ = register_auth(c, "tguser")
        link = c.post("/api/telegram-link", headers=auth)
        assert link.status_code == 200, link.text
        code = link.json()["code"]
        assert len(code) == 32
        assert c.get("/api/telegram-link", headers=auth).json()["connected"] is False
        assert c.post("/api/telegram-link/confirm", json={"code": code}, headers={
            "X-Telegram-Bot-Secret": "test-telegram-secret", "X-Telegram-Chat-Id": "123"
        }).status_code == 200
        assert c.get("/api/telegram-link", headers=auth).json() == {"connected": True}


def test_account_deletion():
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, _ = register_auth(c, "deleteuser")
        task = c.post("/api/tasks", headers=auth, json={
            "title": "gone", "deadline": iso_naive(datetime.now(timezone.utc) + timedelta(days=2))
        }).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={
            "task_id": task["id"], "notify_before_hours": 24
        }).status_code == 200
        assert c.put(f"/api/tasks/{task['id']}/note", headers=auth, json={"note": "gone"}).status_code == 200
        assert c.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={
            "filename": "gone.txt", "content_type": "text/plain", "data": "Z29uZQ=="
        }).status_code == 200
        assert c.post("/api/telegram-link", headers=auth).status_code == 200
        assert c.request("DELETE", "/api/account", headers=auth, json={"password": "wrong"}).status_code == 401
        assert c.request("DELETE", "/api/account", headers=auth, json={"password": "я" * 40}).status_code == 422
        assert c.request("DELETE", "/api/account", headers=auth, json={"password": "abc123"}).status_code == 200
        assert c.get("/api/tasks", headers=auth).status_code == 401
        import sqlite3
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT count(*) FROM users").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM tasks WHERE id=?", (task["id"],)).fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM notification_settings").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM task_notes").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM task_attachments").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM telegram_links").fetchone()[0] == 0
        db.close()


def test_notification_channels_and_migration():
    import sqlite3
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, _ = register_auth(c, "channeluser")
        task = c.post("/api/tasks", headers=auth, json={
            "title": "channels", "deadline": iso_naive(datetime.now(timezone.utc) + timedelta(days=2))
        }).json()["task"]
        assert c.post("/api/notifications", headers=auth, json={
            "task_id": task["id"], "notify_before_hours": 24
        }).status_code == 200
        db = sqlite3.connect(main.DB_PATH)
        db.execute("UPDATE tasks SET deadline=? WHERE id=?", (
            iso_naive(datetime.now(timezone.utc) - timedelta(hours=1)), task["id"]
        ))
        db.commit()
        db.close()
        due = c.get("/api/due-notifications", headers=auth).json()["due"]
        reminder_id = next(item["id"] for item in due if item["status"] == "reminder")
        assert c.post("/api/due-notifications/ack", headers=auth, json={"ids": [reminder_id]}).status_code == 200
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT browser_notified, telegram_notified FROM notification_settings WHERE id=?", (reminder_id,)).fetchone() == (1, 0)
        assert db.execute("SELECT browser_overdue_notified, telegram_overdue_notified FROM tasks WHERE id=?", (task["id"],)).fetchone() == (1, 0)
        db.close()

    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "legacy.db")
    db = sqlite3.connect(main.DB_PATH)
    db.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, theme TEXT);
        CREATE TABLE tasks (id INTEGER PRIMARY KEY, owner_id TEXT, title TEXT, deadline TEXT, completed INTEGER DEFAULT 0, overdue_notified INTEGER DEFAULT 0);
        CREATE TABLE notification_settings (id INTEGER PRIMARY KEY, owner_id TEXT, task_id INTEGER, notify_before_hours INTEGER, notified INTEGER DEFAULT 0);
    """)
    db.execute("INSERT INTO tasks (owner_id, title, overdue_notified) VALUES ('1', 'old', 1)")
    db.execute("INSERT INTO notification_settings (owner_id, task_id, notify_before_hours, notified) VALUES ('1', 1, 1, 1)")
    db.commit()
    db.close()
    with TestClient(app):
        pass
    db = sqlite3.connect(main.DB_PATH)
    assert db.execute("SELECT browser_overdue_notified, telegram_overdue_notified FROM tasks").fetchone() == (1, 1)
    assert db.execute("SELECT browser_notified, telegram_notified FROM notification_settings").fetchone() == (1, 1)
    db.close()


def test_hardening_regressions():
    import asyncio, sqlite3
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    main._rate_attempts.clear()
    with TestClient(app, raise_server_exceptions=False) as c:
        auth, uid = register_auth(c, "hardenuser")
        task = c.post("/api/tasks", headers=auth, json={"title": "hard"}).json()["task"]

        # risky MIME is forced to octet-stream by the allowlist
        r = c.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={
            "filename": "x.html", "content_type": "text/html", "data": "PGgxPkkgb3duPg=="})
        assert r.status_code == 200, r.text
        list_ = c.get(f"/api/tasks/{task['id']}/attachments", headers=auth).json()["attachments"]
        assert list_[0]["content_type"] == "application/octet-stream", list_
        assert c.get(f"/api/attachments/{list_[0]['id']}", headers=auth).headers["content-type"].startswith("application/octet-stream")

        # fill until the per-owner count quota rejects (default 200, minus the 1 already uploaded)
        existing = c.get(f"/api/tasks/{task['id']}/attachments", headers=auth).json()["attachments"]
        QUOTA_MAX = main.ATTACHMENT_MAX_COUNT
        for i in range(QUOTA_MAX - len(existing)):
            r = c.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={
                "filename": f"f{i}.txt", "content_type": "text/plain", "data": "YQ=="})
            assert r.status_code == 200, (i, r.text)

        # count quota hit
        assert c.post(f"/api/tasks/{task['id']}/attachments", headers=auth, json={
            "filename": "over.txt", "content_type": "text/plain", "data": "YQ=="}).status_code == 400

        # total-size quota hit (default 50 MB): fill until sum > 50MB
        # we don't want to upload MBs in a check, so lower the constant temporarily
        # total-size quota: one file near the per-file cap can slip past the
        # default total of 50 MB, so lower the total and use a FRESH owner
        auth2, _ = register_auth(c, "hardenuser2")
        t2 = c.post("/api/tasks", headers=auth2, json={"title": "hard2"}).json()["task"]
        old_total = main.ATTACHMENT_MAX_TOTAL_MB
        main.ATTACHMENT_MAX_TOTAL_MB = 1  # 1 MB total
        # ~700 000 bytes content per file, base64 ~933 336 chars (under the 2M-char model limit)
        big = "AAAA" * 233334
        r = c.post(f"/api/tasks/{t2['id']}/attachments", headers=auth2, json={
            "filename": "big1.bin", "content_type": "application/octet-stream", "data": big})
        assert r.status_code == 200, r.text  # 700KB, under per-file cap, total still under 1MB
        r = c.post(f"/api/tasks/{t2['id']}/attachments", headers=auth2, json={
            "filename": "big2.bin", "content_type": "application/octet-stream", "data": big})
        assert r.status_code == 400, (r.status_code, r.text)  # total would exceed 1MB
        main.ATTACHMENT_MAX_TOTAL_MB = old_total

        # telegram link code expires
        link = c.post("/api/telegram-link", headers=auth)
        assert link.status_code == 200, link.text
        code = link.json()["code"]
        # backdate the code to force expiry
        db = sqlite3.connect(main.DB_PATH)
        db.execute("UPDATE telegram_links SET created_at='2000-01-01 00:00:00' WHERE code=?", (code,))
        db.commit(); db.close()
        assert c.post("/api/telegram-link/confirm", json={"code": code}, headers={
            "X-Telegram-Bot-Secret": "test-telegram-secret", "X-Telegram-Chat-Id": "123"
        }).status_code == 404

        # Guest cleanup follows owner activity, not the original task timestamp.
        c.cookies.clear()
        guest = {"X-Guest-Id": "00000000-0000-4000-8000-000000000005"}
        fresh = c.post("/api/tasks", headers=guest, json={"title": "fresh"}).json()["task"]
        stale_owner = "guest:00000000-0000-4000-8000-000000000006"
        db = sqlite3.connect(main.DB_PATH)
        db.execute("INSERT INTO tasks (owner_id, title, created_at) VALUES (?,?,?)",
                   (stale_owner, "stale", iso_naive(datetime.now(timezone.utc))))
        db.execute("INSERT INTO guest_owners (owner_id, last_activity) VALUES (?,?)",
                   (stale_owner, iso_naive(datetime.now(timezone.utc) - timedelta(days=60))))
        db.commit(); db.close()
        asyncio.new_event_loop().run_until_complete(main._cleanup_guest_data())
        db = sqlite3.connect(main.DB_PATH)
        assert db.execute("SELECT COUNT(*) FROM tasks WHERE title='stale'").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM tasks WHERE id=?", (fresh["id"],)).fetchone()[0] == 1
        db.close()


def test_guest_limits_and_telegram_conflict():
    import sqlite3
    tmp = tempfile.mkdtemp()
    main.DB_PATH = os.path.join(tmp, "check.db")
    old_max, old_rate = main.GUEST_MAX_TASKS, main.GUEST_RATE_LIMIT
    main.GUEST_MAX_TASKS, main.GUEST_RATE_LIMIT = 1, 60
    main._rate_attempts.clear()
    try:
        with TestClient(app, raise_server_exceptions=False) as c:
            guest = {"X-Guest-Id": "00000000-0000-4000-8000-000000000007"}
            assert c.post("/api/tasks", headers=guest, json={"title": "first"}).status_code == 200
            assert c.post("/api/tasks", headers=guest, json={"title": "over"}).status_code == 400
            main.GUEST_RATE_LIMIT = 1
            main._rate_attempts.clear()
            assert c.patch("/api/tasks/1", headers=guest, json={"title": "limited"}).status_code == 200
            assert c.patch("/api/tasks/1", headers=guest, json={"title": "blocked"}).status_code == 429

            first, _ = register_auth(c, "telegramone")
            second, _ = register_auth(c, "telegramtwo")
            code_one = c.post("/api/telegram-link", headers=first).json()["code"]
            code_two = c.post("/api/telegram-link", headers=second).json()["code"]
            bot_headers = {"X-Telegram-Bot-Secret": "test-telegram-secret", "X-Telegram-Chat-Id": "321"}
            assert c.post("/api/telegram-link/confirm", json={"code": code_one}, headers=bot_headers).status_code == 200
            conflict = c.post("/api/telegram-link/confirm", json={"code": code_two}, headers=bot_headers)
            assert conflict.status_code == 409, conflict.text
            db = sqlite3.connect(main.DB_PATH)
            assert db.execute("SELECT code, chat_id FROM telegram_links WHERE code=?", (code_two,)).fetchone() == (code_two, None)
            db.close()
    finally:
        main.GUEST_MAX_TASKS, main.GUEST_RATE_LIMIT = old_max, old_rate
        main._rate_attempts.clear()

    # Attachment filenames must not be embedded into markup or inline JavaScript.
    html = open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8").read()
    renderer = html[html.index("async function renderAttachments"):html.index("async function downloadAttachment")]
    malicious_filename = "');alert(document.domain);('"
    assert malicious_filename not in renderer
    assert "onclick" not in renderer
    assert "downloadAttachment('+a.id" not in renderer
    assert "link.textContent='📄 '+a.filename" in renderer
    assert "link.addEventListener('click'" in renderer

    # Telegram response fields must not be interpolated into HTML.
    telegram = html[html.index("async function telegramLink"):html.index("async function changePassword")]
    assert "innerHTML" not in telegram
    assert "el.replaceChildren('Откройте @' + data.bot_username" in telegram
    assert "command.textContent = '/start ' + data.code" in telegram


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("\nall checks passed")
