import os, re, time, uuid, math, base64, secrets, sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import asyncio
import aiosqlite, bcrypt, jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

# ---- config ----
DB_PATH = os.getenv("TODO_DB_PATH", str(Path(__file__).parent / "data" / "todo.db"))
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_ALG = "HS256"
AUTH_COOKIE = "todo_session"
CSRF_COOKIE = "todo_csrf"
AUTH_COOKIE_MAX_AGE = 30 * 24 * 60 * 60
MIN_DEADLINE_HOURS = 12
AUTH_RATE_LIMIT = int(os.getenv("AUTH_RATE_LIMIT", "5"))
AUTH_RATE_WINDOW = int(os.getenv("AUTH_RATE_WINDOW", "60"))
AUTH_RATE_MEMORY_LIMIT = 10000
TELEGRAM_LINK_TTL_MINUTES = int(os.getenv("TELEGRAM_LINK_TTL_MINUTES", "15"))
GUEST_DATA_TTL_DAYS = int(os.getenv("GUEST_DATA_TTL_DAYS", "30"))
GUEST_MAX_TASKS = int(os.getenv("GUEST_MAX_TASKS", "100"))
GUEST_RATE_LIMIT = int(os.getenv("GUEST_RATE_LIMIT", "60"))
GUEST_RATE_WINDOW = int(os.getenv("GUEST_RATE_WINDOW", "60"))
ATTACHMENT_MAX_TOTAL_MB = int(os.getenv("ATTACHMENT_MAX_TOTAL_MB", "50"))
ATTACHMENT_MAX_COUNT = int(os.getenv("ATTACHMENT_MAX_COUNT", "200"))
# MIME allowlist: unknown (and risky, e.g. text/html, image/svg+xml) types
# are silently downgraded to application/octet-stream, so a stored attachment
# can never be rendered as active content on the site origin.
ALLOWED_ATTACHMENT_TYPES = {
    "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp",
    "application/pdf", "text/plain", "application/octet-stream",
}
_rate_attempts: dict[str, list[float]] = {}

RE_USERNAME = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{2,30}$")
RE_PASSWORD = re.compile(r"^[a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]{6,}$")


def _check_rate_limit(request: Request, scope: str = "auth", limit: int = AUTH_RATE_LIMIT,
                      window: int = AUTH_RATE_WINDOW) -> None:
    """ponytail: in-memory sliding window, no redis dependency."""
    ip = request.client.host if request.client else "127.0.0.1"
    bucket = f"{scope}:{ip}"
    now = time.time()
    cutoff = now - window
    _rate_attempts.setdefault(bucket, [])
    _rate_attempts[bucket] = [t for t in _rate_attempts[bucket] if t > cutoff]
    if len(_rate_attempts[bucket]) >= limit:
        raise HTTPException(429, "Слишком много запросов. Подождите минуту.")
    _rate_attempts[bucket].append(now)
    # bounded map: evict the least-recently-active bucket instead of wiping every
    # IPC's history (which opened a window to bypass the limit).
    if len(_rate_attempts) > AUTH_RATE_MEMORY_LIMIT:
        victim = min(_rate_attempts, key=lambda k: _rate_attempts[k][-1])
        del _rate_attempts[victim]


async def _cleanup_guest_data():
    """Delete inactive guest owners and all their associated data."""
    try:
        cutoff = iso_naive(datetime.now(timezone.utc) - timedelta(days=GUEST_DATA_TTL_DAYS))
        db = await get_db()
        try:
            owners = await _fetchall(db, "SELECT owner_id FROM guest_owners WHERE last_activity <= ?", (cutoff,))
            for row in owners:
                owner_id = row["owner_id"]
                await db.execute("DELETE FROM notification_settings WHERE owner_id=?", (owner_id,))
                await db.execute("DELETE FROM task_notes WHERE owner_id=?", (owner_id,))
                await db.execute("DELETE FROM task_attachments WHERE owner_id=?", (owner_id,))
                await db.execute("DELETE FROM tasks WHERE owner_id=?", (owner_id,))
                await db.execute("DELETE FROM guest_owners WHERE owner_id=?", (owner_id,))
            await db.commit()
        finally:
            await db.close()
    except Exception:
        return


async def _guest_cleanup_loop():
    while True:
        await asyncio.sleep(3600)
        await _cleanup_guest_data()


# ---- lifespan ----
@asynccontextmanager
async def lifespan(app: FastAPI):
    if not JWT_SECRET:
        raise RuntimeError("JWT_SECRET env var is required. Generate: python -c 'import secrets; print(secrets.token_hex(32))'")
    await init_db()
    cleaner = asyncio.create_task(_guest_cleanup_loop())
    yield
    cleaner.cancel()
    try:
        await cleaner
    except asyncio.CancelledError:
        pass


app = FastAPI(lifespan=lifespan)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        # ponytail: permits current inline UI; remove unsafe-inline after moving it to external files.
        "Content-Security-Policy": "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })
    return response


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/api/config")
async def get_config():
    """Отдаёт фронту константы, дублирующиеся в JS (floor дедлайна и т.п.)."""
    return {"min_deadline_hours": MIN_DEADLINE_HOURS}


@app.get("/")
async def index():
    return FileResponse(Path(__file__).parent / "index.html", headers={"Cache-Control": "no-store"})


# ---- db helpers ----
async def get_db():
    db = await aiosqlite.connect(DB_PATH, timeout=10)
    db.row_factory = aiosqlite.Row
    return db


async def _fetchall(db, sql, params=None):
    cur = await db.execute(sql, params or ())
    return await cur.fetchall()


async def init_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    db = await get_db()
    await db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            theme TEXT DEFAULT 'light',
            token_version INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            deadline TEXT,
            completed INTEGER DEFAULT 0,
            completed_at TEXT,
            overdue_notified INTEGER DEFAULT 0,
            browser_overdue_notified INTEGER DEFAULT 0,
            telegram_overdue_notified INTEGER DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS notification_settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            task_id INTEGER NOT NULL,
            notify_before_hours INTEGER NOT NULL,
            notified INTEGER DEFAULT 0,
            browser_notified INTEGER DEFAULT 0,
            telegram_notified INTEGER DEFAULT 0,
            UNIQUE(owner_id, task_id, notify_before_hours)
        );
        CREATE TABLE IF NOT EXISTS telegram_links (
            owner_id TEXT PRIMARY KEY,
            chat_id INTEGER UNIQUE,
            code TEXT UNIQUE,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS task_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            task_id INTEGER NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            drawing TEXT DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(owner_id, task_id)
        );
        CREATE TABLE IF NOT EXISTS task_attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            task_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            content_type TEXT NOT NULL,
            data BLOB NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS guest_owners (
            owner_id TEXT PRIMARY KEY,
            last_activity TEXT NOT NULL DEFAULT (datetime('now'))
        );
    """)
    # idempotent migrations for databases created by older releases
    cols = await _fetchall(db, "PRAGMA table_info(tasks)")
    task_columns = {r["name"] for r in cols}
    if "overdue_notified" not in task_columns:
        await db.execute("ALTER TABLE tasks ADD COLUMN overdue_notified INTEGER DEFAULT 0")
    for column in ("browser_overdue_notified", "telegram_overdue_notified"):
        if column not in task_columns:
            await db.execute(f"ALTER TABLE tasks ADD COLUMN {column} INTEGER DEFAULT 0")
            await db.execute(f"UPDATE tasks SET {column}=overdue_notified")
    notification_cols = await _fetchall(db, "PRAGMA table_info(notification_settings)")
    notification_columns = {r["name"] for r in notification_cols}
    for column in ("browser_notified", "telegram_notified"):
        if column not in notification_columns:
            await db.execute(f"ALTER TABLE notification_settings ADD COLUMN {column} INTEGER DEFAULT 0")
            await db.execute(f"UPDATE notification_settings SET {column}=notified")
    user_cols = await _fetchall(db, "PRAGMA table_info(users)")
    if "token_version" not in {r["name"] for r in user_cols}:
        await db.execute("ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 0")
    note_cols = await _fetchall(db, "PRAGMA table_info(task_notes)")
    if "drawing" not in {r["name"] for r in note_cols}:
        await db.execute("ALTER TABLE task_notes ADD COLUMN drawing TEXT DEFAULT ''")
    # Existing guest data had no activity record; its latest task timestamp is the
    # only available activity signal during this one-time backfill.
    if "created_at" in task_columns:
        await db.execute("INSERT OR IGNORE INTO guest_owners (owner_id, last_activity) SELECT owner_id, MAX(created_at) FROM tasks WHERE owner_id LIKE 'guest:%' GROUP BY owner_id")
    await db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE INDEX IF NOT EXISTS idx_tasks_owner_deadline ON tasks(owner_id, completed, deadline);
        CREATE INDEX IF NOT EXISTS idx_notifications_owner_task ON notification_settings(owner_id, task_id);
        CREATE INDEX IF NOT EXISTS idx_guest_owners_activity ON guest_owners(last_activity);
    """)
    await db.commit()
    await db.close()


# ---- auth helpers ----
def make_token(user_id: int, token_version: int = 0) -> str:
    return jwt.encode({"uid": user_id, "ver": token_version, "exp": datetime.now(timezone.utc) + timedelta(days=30)}, JWT_SECRET, algorithm=JWT_ALG)


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except Exception:
        return None


def parse_dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def iso_naive(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")


def check_deadline(value: str) -> str:
    try:
        dl = parse_dt(value)
    except ValueError:
        raise HTTPException(400, "Некорректный формат дедлайна")
    if dl < datetime.now(timezone.utc) + timedelta(hours=MIN_DEADLINE_HOURS):
        raise HTTPException(400, f"Дедлайн не может быть в прошлом или менее чем через {MIN_DEADLINE_HOURS} часов")
    return iso_naive(dl)


def validate_credentials(username: str, password: str) -> None:
    if not RE_USERNAME.match(username):
        raise HTTPException(400, "Никнейм: только латиница и цифры, от 3 символов, начинается с буквы")
    if not RE_PASSWORD.match(password):
        raise HTTPException(400, "Пароль: только латиница, цифры и спецсимволы, минимум 6")


# ---- resolve owner ----
async def resolve_owner(request: Request) -> tuple[str, dict | None]:
    token = request.cookies.get(AUTH_COOKIE, "")
    if token:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf = request.cookies.get(CSRF_COOKIE, "")
            supplied = request.headers.get("X-CSRF-Token", "")
            if not csrf or not secrets.compare_digest(csrf, supplied):
                raise HTTPException(403, "Недействительный CSRF-токен")
        claims = decode_token(token)
        if not claims:
            raise HTTPException(401, "Сессия истекла. Войдите заново.")
        uid = claims["uid"]
        db = await get_db()
        try:
            user = await _fetchall(db, "SELECT * FROM users WHERE id=?", (uid,))
            if not user or claims.get("ver", 0) != user[0]["token_version"]:
                raise HTTPException(401, "Аккаунт не найден. Войдите заново.")
            return (str(uid), dict(user[0]))
        finally:
            await db.close()
    guest = request.headers.get("X-Guest-Id", "")
    try:
        guest = str(uuid.UUID(guest))
    except ValueError:
        raise HTTPException(401, "Требуется авторизация или гостевой ID")
    owner_id = f"guest:{guest}"
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        _check_rate_limit(request, "guest", GUEST_RATE_LIMIT, GUEST_RATE_WINDOW)
    db = await get_db()
    try:
        await db.execute("INSERT INTO guest_owners (owner_id, last_activity) VALUES (?,datetime('now')) ON CONFLICT(owner_id) DO UPDATE SET last_activity=datetime('now')", (owner_id,))
        await db.commit()
    finally:
        await db.close()
    return (owner_id, None)


# ==================== MODELS ====================
class RegisterReq(BaseModel):
    username: str = Field(min_length=3, max_length=31)
    password: str = Field(min_length=6, max_length=72)


class LoginReq(BaseModel):
    username: str
    password: str = Field(max_length=72)


class TaskReq(BaseModel):
    title: str = Field(min_length=1, max_length=200, pattern=r".*\S.*")
    description: str = Field(default="", max_length=2000)
    deadline: str | None = None


_UNSET = object()


class TaskPatchReq(BaseModel):
    title: str | None = Field(default=_UNSET, min_length=1, max_length=200, pattern=r".*\S.*")
    description: str | None = Field(default=_UNSET, max_length=2000)
    deadline: str | None = Field(default=_UNSET)


class ThemeReq(BaseModel):
    theme: Literal["light", "dark"]


class NotifyReq(BaseModel):
    task_id: int
    notify_before_hours: int = Field(ge=1, le=8760)


class PasswordReq(BaseModel):
    current_password: str = Field(max_length=72)
    new_password: str = Field(min_length=6, max_length=72)


class DeleteAccountReq(BaseModel):
    password: str = Field(max_length=72)


class NotificationAckReq(BaseModel):
    ids: list[int] = Field(max_length=100)


class TelegramCodeReq(BaseModel):
    code: str = Field(min_length=32, max_length=32)


class NoteReq(BaseModel):
    note: str = Field(default="", max_length=10000)
    drawing: str = Field(default="", max_length=2_000_000)


class AttachmentReq(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(max_length=100)
    data: str = Field(max_length=2_000_000)


# ==================== AUTH ROUTES ===
def auth_response(uid: int, username: str, theme: str, secure: bool, token_version: int = 0):
    csrf = secrets.token_urlsafe(32)
    response = JSONResponse({"ok": True, "username": username, "theme": theme, "csrf_token": csrf})
    response.set_cookie(AUTH_COOKIE, make_token(uid, token_version), max_age=AUTH_COOKIE_MAX_AGE,
                        httponly=True, secure=secure, samesite="lax")
    response.set_cookie(CSRF_COOKIE, csrf, max_age=AUTH_COOKIE_MAX_AGE,
                        secure=secure, samesite="lax")
    return response


@app.post("/api/register")
async def register(data: RegisterReq, request: Request):
    _check_rate_limit(request, "auth", AUTH_RATE_LIMIT, AUTH_RATE_WINDOW)
    username = data.username.strip()
    validate_credentials(username, data.password)
    db = await get_db()
    try:
        existing = await _fetchall(db, "SELECT id FROM users WHERE username=? COLLATE NOCASE", (username,))
        if existing:
            raise HTTPException(400, "Имя уже занято")
        pw = bcrypt.hashpw(data.password.encode(), bcrypt.gensalt()).decode()
        c = await db.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", (username, pw))
        await db.commit()
        uid = c.lastrowid
        return auth_response(uid, username, "light", request.url.scheme == "https")
    finally:
        await db.close()


@app.post("/api/login")
async def login(data: LoginReq, request: Request):
    _check_rate_limit(request)
    if len(data.password.encode()) > 72:
        raise HTTPException(422, "Пароль не может быть длиннее 72 байт")
    db = await get_db()
    try:
        user = await _fetchall(db, "SELECT * FROM users WHERE username=? COLLATE NOCASE", (data.username.strip(),))
        if not user or not bcrypt.checkpw(data.password.encode(), user[0]["password_hash"].encode()):
            raise HTTPException(401, "Неверный логин или пароль")
        return auth_response(user[0]["id"], user[0]["username"], user[0]["theme"], request.url.scheme == "https", user[0]["token_version"])
    finally:
        await db.close()


@app.get("/api/session")
async def get_session(request: Request):
    _, user = await resolve_owner(request)
    if not user:
        raise HTTPException(401, "Требуется авторизация")
    return {"username": user["username"], "theme": user["theme"], "csrf_token": request.cookies.get(CSRF_COOKIE, "")}


@app.post("/api/logout")
async def logout(request: Request):
    _, user = await resolve_owner(request)
    if user:
        db = await get_db()
        try:
            await db.execute("UPDATE users SET token_version=token_version+1 WHERE id=?", (user["id"],))
            await db.commit()
        finally:
            await db.close()
    response = Response('{"ok":true}', media_type="application/json")
    secure = request.url.scheme == "https"
    response.delete_cookie(AUTH_COOKIE, secure=secure, samesite="lax")
    response.delete_cookie(CSRF_COOKIE, secure=secure, samesite="lax")
    return response


@app.put("/api/password")
async def change_password(data: PasswordReq, request: Request):
    _, user = await resolve_owner(request)
    if len(data.current_password.encode()) > 72 or len(data.new_password.encode()) > 72:
        raise HTTPException(422, "Пароль не может быть длиннее 72 байт")
    validate_credentials(user["username"], data.new_password)
    if not bcrypt.checkpw(data.current_password.encode(), user["password_hash"].encode()):
        raise HTTPException(401, "Неверный пароль")
    db = await get_db()
    try:
        pw = bcrypt.hashpw(data.new_password.encode(), bcrypt.gensalt()).decode()
        await db.execute("UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?", (pw, user["id"]))
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


@app.delete("/api/account")
async def delete_account(data: DeleteAccountReq, request: Request):
    _, user = await resolve_owner(request)
    if len(data.password.encode()) > 72:
        raise HTTPException(422, "Пароль не может быть длиннее 72 байт")
    if not bcrypt.checkpw(data.password.encode(), user["password_hash"].encode()):
        raise HTTPException(401, "Неверный пароль")
    db = await get_db()
    try:
        owner_id = str(user["id"])
        await db.execute("DELETE FROM telegram_links WHERE owner_id=?", (owner_id,))
        await db.execute("DELETE FROM notification_settings WHERE owner_id=?", (owner_id,))
        await db.execute("DELETE FROM task_notes WHERE owner_id=?", (owner_id,))
        await db.execute("DELETE FROM task_attachments WHERE owner_id=?", (owner_id,))
        await db.execute("DELETE FROM tasks WHERE owner_id=?", (owner_id,))
        await db.execute("DELETE FROM users WHERE id=?", (user["id"],))
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


@app.post("/api/telegram-link")
async def create_telegram_link(request: Request):
    owner_id, _ = await resolve_owner(request)
    code = uuid.uuid4().hex
    db = await get_db()
    try:
        await db.execute("INSERT INTO telegram_links (owner_id, code, chat_id) VALUES (?,?,NULL) ON CONFLICT(owner_id) DO UPDATE SET code=excluded.code, chat_id=NULL, created_at=datetime('now')", (owner_id, code))
        await db.commit()
    finally:
        await db.close()
    return {"code": code, "bot_username": os.getenv("TELEGRAM_BOT_USERNAME", "notification12908_bot")}


@app.get("/api/telegram-link")
async def get_telegram_link(request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        rows = await _fetchall(db, "SELECT chat_id FROM telegram_links WHERE owner_id=?", (owner_id,))
        return {"connected": bool(rows and rows[0]["chat_id"])}
    finally:
        await db.close()


@app.post("/api/telegram-link/confirm")
async def confirm_telegram_link(data: TelegramCodeReq, request: Request):
    secret = os.getenv("TELEGRAM_BOT_SECRET", "")
    if not secret or request.headers.get("X-Telegram-Bot-Secret") != secret:
        raise HTTPException(401, "Недействительный Telegram запрос")
    chat_id = request.headers.get("X-Telegram-Chat-Id", "")
    if not chat_id.lstrip("-").isdigit():
        raise HTTPException(400, "Некорректный Telegram chat ID")
    db = await get_db()
    try:
        row = await _fetchall(db, "SELECT owner_id, created_at FROM telegram_links WHERE code=?", (data.code,))
        if not row:
            raise HTTPException(404, "Код не найден или истёк")
        age = datetime.utcnow() - datetime.fromisoformat(row[0]["created_at"])
        if age > timedelta(minutes=TELEGRAM_LINK_TTL_MINUTES):
            raise HTTPException(404, "Код не найден или истёк")
        try:
            await db.execute("UPDATE telegram_links SET chat_id=?, code=NULL WHERE owner_id=?", (int(chat_id), row[0]["owner_id"]))
            await db.commit()
        except sqlite3.IntegrityError:
            await db.rollback()
            raise HTTPException(409, "Этот Telegram уже подключён к другому аккаунту")
    finally:
        await db.close()
    return {"ok": True}


# ==================== TASK ROUTES ====================
@app.get("/api/tasks/{task_id}/note")
async def get_task_note(task_id: int, request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        task = await _fetchall(db, "SELECT id FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not task:
            raise HTTPException(404, "Задача не найдена")
        rows = await _fetchall(db, "SELECT note, drawing, updated_at FROM task_notes WHERE task_id=? AND owner_id=?", (task_id, owner_id))
        return {"note": rows[0]["note"] if rows else "", "drawing": rows[0]["drawing"] if rows else "", "updated_at": rows[0]["updated_at"] if rows else None}
    finally:
        await db.close()


@app.put("/api/tasks/{task_id}/note")
async def save_task_note(task_id: int, data: NoteReq, request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        task = await _fetchall(db, "SELECT id FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not task:
            raise HTTPException(404, "Задача не найдена")
        await db.execute("INSERT INTO task_notes (owner_id, task_id, note, drawing, updated_at) VALUES (?,?,?,?,datetime('now')) ON CONFLICT(owner_id,task_id) DO UPDATE SET note=excluded.note, drawing=excluded.drawing, updated_at=datetime('now')", (owner_id, task_id, data.note, data.drawing))
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


@app.get("/api/tasks/{task_id}/attachments")
async def get_attachments(task_id: int, request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        task = await _fetchall(db, "SELECT id FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not task:
            raise HTTPException(404, "Задача не найдена")
        rows = await _fetchall(db, "SELECT id, filename, content_type, created_at FROM task_attachments WHERE task_id=? AND owner_id=? ORDER BY id", (task_id, owner_id))
        return {"attachments": [dict(row) for row in rows]}
    finally:
        await db.close()


@app.post("/api/tasks/{task_id}/attachments")
async def add_attachment(task_id: int, data: AttachmentReq, request: Request):
    owner_id, _ = await resolve_owner(request)
    content_type = data.content_type if data.content_type in ALLOWED_ATTACHMENT_TYPES else "application/octet-stream"
    try:
        content = base64.b64decode(data.data, validate=True)
    except ValueError:
        raise HTTPException(400, "Некорректный файл")
    if len(content) > 1_000_000:
        raise HTTPException(400, "Файл не может быть больше 1 МБ")
    db = await get_db()
    try:
        await db.execute("BEGIN IMMEDIATE")
        task = await _fetchall(db, "SELECT id FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not task:
            raise HTTPException(404, "Задача не найдена")
        # per-owner quotas so a burst of max-size uploads can't fill the disk
        count_row = (await _fetchall(db, "SELECT COUNT(*) AS n FROM task_attachments WHERE owner_id=?", (owner_id,)))[0]
        if count_row["n"] >= ATTACHMENT_MAX_COUNT:
            raise HTTPException(400, "Достигнут лимит числа вложений")
        total = (await _fetchall(db, "SELECT COALESCE(SUM(LENGTH(data)),0) AS b FROM task_attachments WHERE owner_id=?", (owner_id,)))[0]["b"]
        if total + len(content) > ATTACHMENT_MAX_TOTAL_MB * 1024 * 1024:
            raise HTTPException(400, f"Суммарный размер вложений не может превышать {ATTACHMENT_MAX_TOTAL_MB} МБ")
        cur = await db.execute("INSERT INTO task_attachments (owner_id, task_id, filename, content_type, data) VALUES (?,?,?,?,?)", (owner_id, task_id, data.filename, content_type, content))
        await db.commit()
        return {"id": cur.lastrowid}
    except Exception:
        await db.rollback()
        raise
    finally:
        await db.close()


@app.get("/api/attachments/{attachment_id}")
async def download_attachment(attachment_id: int, request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        rows = await _fetchall(db, "SELECT filename, content_type, data FROM task_attachments WHERE id=? AND owner_id=?", (attachment_id, owner_id))
        if not rows:
            raise HTTPException(404, "Файл не найден")
        row = rows[0]
        # safer fallback for legacy rows whose content_type predates the allowlist
        ct = row["content_type"] if row["content_type"] in ALLOWED_ATTACHMENT_TYPES else "application/octet-stream"
        return Response(bytes(row["data"]), media_type=ct, headers={"Content-Disposition": "attachment; filename=attachment"})
    finally:
        await db.close()


@app.delete("/api/attachments/{attachment_id}")
async def delete_attachment(attachment_id: int, request: Request):
    owner_id, _ = await resolve_owner(request)
    db = await get_db()
    try:
        cur = await db.execute("DELETE FROM task_attachments WHERE id=? AND owner_id=?", (attachment_id, owner_id))
        if not cur.rowcount:
            raise HTTPException(404, "Файл не найден")
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


@app.get("/api/tasks")
async def get_tasks(request: Request, filter: str = "all", tz: str = "UTC"):
    owner_id, user = await resolve_owner(request)
    is_guest = owner_id.startswith("guest:")
    db = await get_db()
    try:
        q = "SELECT t.*, (SELECT COUNT(*) FROM notification_settings ns WHERE ns.task_id=t.id AND ns.owner_id=?) as notify_count FROM tasks t WHERE t.owner_id=?"
        params: list = [owner_id, owner_id]
        now = datetime.now(timezone.utc)
        try:
            local_now = now.astimezone(ZoneInfo(tz))
        except (ZoneInfoNotFoundError, ValueError):
            raise HTTPException(400, "Некорректный часовой пояс")
        if filter == "completed":
            q += " AND completed=1"
        elif filter == "uncompleted":
            q += " AND completed=0"
        elif filter == "today":
            end_of_day = local_now.replace(hour=23, minute=59, second=59, microsecond=0)
            q += " AND deadline IS NOT NULL AND completed=0 AND deadline >= ? AND deadline <= ?"
            params.extend((iso_naive(now), iso_naive(end_of_day)))
        elif filter.endswith("d") and filter[:-1].isdigit():
            days = int(filter[:-1])
            if days > 365:
                raise HTTPException(400, "Фильтр: максимум 365 дней")
            q += " AND deadline IS NOT NULL AND completed=0 AND deadline >= ? AND deadline <= ?"
            params.extend((iso_naive(now), iso_naive(now + timedelta(days=days))))
        elif filter != "all":
            raise HTTPException(400, "Некорректный фильтр")
        q += " ORDER BY completed ASC, case when deadline is null then 1 else 0 end, deadline ASC, created_at DESC"
        rows = await _fetchall(db, q, tuple(params))
        return {"tasks": [dict(r) for r in rows], "is_guest": is_guest}
    finally:
        await db.close()


@app.post("/api/tasks")
async def create_task(data: TaskReq, request: Request):
    owner_id, user = await resolve_owner(request)
    is_guest = owner_id.startswith("guest:")
    if is_guest and data.deadline:
        raise HTTPException(400, "Дедлайны недоступны в гостевом режиме")
    if data.deadline:
        data.deadline = check_deadline(data.deadline)
    db = await get_db()
    try:
        if is_guest:
            count = (await _fetchall(db, "SELECT COUNT(*) AS n FROM tasks WHERE owner_id=?", (owner_id,)))[0]["n"]
            if count >= GUEST_MAX_TASKS:
                raise HTTPException(400, "Достигнут лимит гостевых задач")
        c = await db.execute("INSERT INTO tasks (owner_id, title, description, deadline) VALUES (?,?,?,?)",
                             (owner_id, data.title.strip(), data.description, data.deadline))
        await db.commit()
        row = await _fetchall(db, "SELECT *, 0 as notify_count FROM tasks WHERE id=?", (c.lastrowid,))
        return {"task": dict(row[0])}
    finally:
        await db.close()


@app.patch("/api/tasks/{task_id}")
async def update_task(task_id: int, data: TaskPatchReq, request: Request):
    owner_id, user = await resolve_owner(request)
    is_guest = owner_id.startswith("guest:")
    if data.title is None or data.description is None:
        raise HTTPException(422, "Название и описание не могут быть null")
    if is_guest and data.deadline is not _UNSET and data.deadline:
        raise HTTPException(400, "Дедлайны недоступны в гостевом режиме")
    db = await get_db()
    try:
        t = await _fetchall(db, "SELECT * FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not t:
            raise HTTPException(404, "Задача не найдена")
        t = t[0]
        if data.deadline is not _UNSET and data.deadline:
            data.deadline = check_deadline(data.deadline)
        title = t["title"] if data.title is _UNSET else data.title.strip()
        desc = t["description"] if data.description is _UNSET else data.description
        deadline = t["deadline"] if data.deadline is _UNSET else data.deadline
        reset_overdue = deadline != t["deadline"]
        await db.execute("UPDATE tasks SET title=?, description=?, deadline=?, overdue_notified=?, browser_overdue_notified=?, telegram_overdue_notified=? WHERE id=?",
                         (title, desc, deadline, 0 if reset_overdue else t["overdue_notified"], 0 if reset_overdue else t["browser_overdue_notified"], 0 if reset_overdue else t["telegram_overdue_notified"], task_id))
        if deadline != t["deadline"]:
            if deadline is None:
                await db.execute("DELETE FROM notification_settings WHERE task_id=? AND owner_id=?", (task_id, owner_id))
            else:
                hours_left = max(1, math.ceil((parse_dt(deadline) - datetime.now(timezone.utc)).total_seconds() / 3600))
                await db.execute("DELETE FROM notification_settings WHERE task_id=? AND owner_id=? AND notify_before_hours >= ?", (task_id, owner_id, hours_left))
                await db.execute("UPDATE notification_settings SET notified=0, browser_notified=0, telegram_notified=0 WHERE task_id=?", (task_id,))
        await db.commit()
        row = await _fetchall(db, "SELECT t.*, (SELECT COUNT(*) FROM notification_settings ns WHERE ns.task_id=t.id AND ns.owner_id=?) as notify_count FROM tasks t WHERE t.id=?", (owner_id, task_id))
        return {"task": dict(row[0])}
    finally:
        await db.close()


@app.delete("/api/tasks/{task_id}")
async def delete_task(task_id: int, request: Request):
    owner_id, user = await resolve_owner(request)
    db = await get_db()
    try:
        c = await db.execute("DELETE FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not c.rowcount:
            raise HTTPException(404, "Задача не найдена")
        await db.execute("DELETE FROM task_notes WHERE task_id=? AND owner_id=?", (task_id, owner_id))
        await db.execute("DELETE FROM task_attachments WHERE task_id=? AND owner_id=?", (task_id, owner_id))
        await db.execute("DELETE FROM notification_settings WHERE task_id=? AND owner_id=?", (task_id, owner_id))
        await db.commit()
        return {"ok": True}
    finally:
        await db.close()


@app.post("/api/tasks/{task_id}/toggle")
async def toggle_task(task_id: int, request: Request):
    owner_id, user = await resolve_owner(request)
    db = await get_db()
    try:
        t = await _fetchall(db, "SELECT * FROM tasks WHERE id=? AND owner_id=?", (task_id, owner_id))
        if not t:
            raise HTTPException(404, "Задача не найдена")
        t = t[0]
        new_val = 0 if t["completed"] else 1
        completed_at = iso_naive(datetime.now(timezone.utc)) if new_val else None
        await db.execute("UPDATE tasks SET completed=?, completed_at=? WHERE id=?", (new_val, completed_at, task_id))
        if new_val:
            await db.execute("DELETE FROM notification_settings WHERE task_id=? AND owner_id=?", (task_id, owner_id))
        else:
            await db.execute("UPDATE notification_settings SET notified=0, browser_notified=0, telegram_notified=0 WHERE task_id=?", (task_id,))
            await db.execute("UPDATE tasks SET overdue_notified=0, browser_overdue_notified=0, telegram_overdue_notified=0 WHERE id=?", (task_id,))
        await db.commit()
        row = await _fetchall(db, "SELECT t.*, (SELECT COUNT(*) FROM notification_settings ns WHERE ns.task_id=t.id AND ns.owner_id=?) as notify_count FROM tasks t WHERE t.id=?", (owner_id, task_id))
        return {"task": dict(row[0])}
    finally:
        await db.close()


# ==================== THEME ====================
@app.put("/api/theme")
async def set_theme(data: ThemeReq, request: Request):
    _, user = await resolve_owner(request)
    if not user:
        raise HTTPException(400, "Тема доступна только после входа")
    db = await get_db()
    try:
        await db.execute("UPDATE users SET theme=? WHERE id=?", (data.theme, user["id"]))
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


# ==================== NOTIFICATIONS ====================
@app.get("/api/notifications")
async def get_notifications(request: Request):
    owner_id, user = await resolve_owner(request)
    db = await get_db()
    try:
        rows = await _fetchall(db, 
            "SELECT ns.*, t.title, t.deadline FROM notification_settings ns JOIN tasks t ON t.id=ns.task_id WHERE ns.owner_id=?",
            (owner_id,),
        )
        return {"notifications": [dict(r) for r in rows]}
    finally:
        await db.close()


@app.post("/api/notifications")
async def add_notification(data: NotifyReq, request: Request):
    owner_id, user = await resolve_owner(request)
    if not user:
        raise HTTPException(400, "Уведомления доступны только после входа")
    db = await get_db()
    try:
        task = await _fetchall(db, "SELECT * FROM tasks WHERE id=? AND owner_id=?", (data.task_id, owner_id))
        if not task:
            raise HTTPException(404, "Задача не найдена")
        t = task[0]
        if t["completed"]:
            raise HTTPException(400, "У выполненной задачи уведомления не настраиваются")
        if not t["deadline"]:
            raise HTTPException(400, "У задачи нет дедлайна")
        dl = parse_dt(t["deadline"])
        notify_at = dl - timedelta(hours=data.notify_before_hours)
        if notify_at < datetime.now(timezone.utc):
            raise HTTPException(400, "Момент уведомления уже прошёл — выберите меньший интервал")
        cur = await db.execute(
            "INSERT OR IGNORE INTO notification_settings (owner_id, task_id, notify_before_hours) VALUES (?,?,?)",
            (owner_id, data.task_id, data.notify_before_hours),
        )
        await db.commit()
        # rowcount=0 => already existed (INSERT OR IGNORE) — don't claim a fresh add
        return {"ok": True, "created": cur.rowcount == 1}
    finally:
        await db.close()


@app.delete("/api/notifications/{notify_id}")
async def remove_notification(notify_id: int, request: Request):
    owner_id, user = await resolve_owner(request)
    db = await get_db()
    try:
        c = await db.execute("DELETE FROM notification_settings WHERE id=? AND owner_id=?", (notify_id, owner_id))
        if not c.rowcount:
            raise HTTPException(404, "Уведомление не найдено")
        await db.commit()
        return {"ok": True}
    finally:
        await db.close()


# ==================== POLL (browser notifications) ====================
@app.post("/api/due-notifications/ack")
async def acknowledge_notifications(data: NotificationAckReq, request: Request):
    owner_id, _ = await resolve_owner(request)
    if not data.ids:
        return {"ok": True}
    db = await get_db()
    try:
        marks = ",".join("?" for _ in data.ids)
        await db.execute(f"UPDATE notification_settings SET browser_notified=1 WHERE owner_id=? AND id IN ({marks})", (owner_id, *data.ids))
        await db.commit()
    finally:
        await db.close()
    return {"ok": True}


@app.get("/api/due-notifications")
async def due_notifications(request: Request):
    """Return due-but-unnotified reminders for the browser to show via Notification API."""
    owner_id, user = await resolve_owner(request)
    db = await get_db()
    try:
        now = datetime.now(timezone.utc)
        rows = await _fetchall(db, """
            SELECT ns.id, ns.task_id, ns.notify_before_hours, t.title, t.deadline
            FROM notification_settings ns
            JOIN tasks t ON t.id = ns.task_id
            WHERE ns.owner_id = ? AND ns.browser_notified = 0 AND t.completed = 0 AND t.deadline IS NOT NULL
        """, (owner_id,))
        due = []
        for r in rows:
            dl = parse_dt(r["deadline"])
            notify_at = dl - timedelta(hours=r["notify_before_hours"])
            if notify_at <= now:
                due.append({"id": r["id"], "task_id": r["task_id"], "title": r["title"],
                            "deadline": r["deadline"], "before_hours": r["notify_before_hours"],
                            "status": "reminder"})
        # Browser acknowledges only notifications it actually displayed.
        # tasks whose deadline has already passed (no extra setup needed) -> overdue alert (fires once per task)
        overdue_rows = await _fetchall(db, """
            SELECT id, title, deadline FROM tasks
            WHERE owner_id = ? AND completed = 0 AND browser_overdue_notified = 0 AND deadline IS NOT NULL AND deadline <= ?
        """, (owner_id, iso_naive(now)))
        if overdue_rows:
            for t in overdue_rows:
                await db.execute("UPDATE tasks SET browser_overdue_notified=1 WHERE id=?", (t["id"],))
            await db.commit()
            for t in overdue_rows:
                due.append({"id": None, "task_id": t["id"], "title": t["title"],
                            "deadline": t["deadline"], "before_hours": 0, "status": "overdue"})
        return {"due": due}
    finally:
        await db.close()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8001")))
