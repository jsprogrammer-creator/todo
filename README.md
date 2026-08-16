# Todo (project1-website)

Простой список задач: FastAPI + SQLite (aiosqlite) + ванильный JS, один
файл-бэкенд (`main.py`), один файл-фронт (`index.html`).

## Возможности
- Регистрация / вход (BCrypt + JWT HS256), токен живёт 30 дней.
- Гостевой режим (без дедлайнов и уведомлений).
- CRUD задач, дедлайны (минимум через 12 часов), фильтры.
- Уведомления-напоминания (браузерные, пока вкладка открыта).
- Тёмная/светлая тема.

## Запуск (PowerShell)
```powershell
# один раз
python -m pip install -r requirements.txt

# нужен секрет для JWT
$env:JWT_SECRET = python -c "import secrets; print(secrets.token_hex(32))"

python main.py   # http://localhost:8001
```

Env-переменные:
- `JWT_SECRET` — обязателен, иначе приложение не стартует.
- `PORT` — порт (по умолчанию 8001).
- `AUTH_RATE_LIMIT` / `AUTH_RATE_WINDOW` — ограничение попыток авторизации
  на IP (по умолчанию 5 / 60 сек).

## Telegram-уведомления

Секреты хранятся только в переменных окружения. `.env.example` содержит их
список и примеры значений, но приложение не загружает файл `.env`
автоматически. В PowerShell задайте нужные значения перед запуском:

```powershell
$env:TELEGRAM_BOT_TOKEN = "..."
$env:TELEGRAM_BOT_SECRET = "..."
```

Для GitHub Secrets используйте: `JWT_SECRET`, `TELEGRAM_BOT_TOKEN`,
`TELEGRAM_BOT_SECRET`, `TELEGRAM_PROXY`.

Запустите отдельно API и бота:
```bash
python main.py
python telegram_bot.py
```

В Todo: «Аккаунт» → «Подключить Telegram» → отправьте боту выданную команду.

## Проверки
```bash
python test_main.py   # exit 0 = всё ок
```

## Структура
- `main.py` — вся серверная логика и API.
- `index.html` — клиент (SPA, без сборки).
- `test_main.py` — самопроверка без фреймворков.
- `data/todo.db` — локальная SQLite-база, исключена из Git. Путь можно задать `TODO_DB_PATH`.
