import asyncio
import os
from datetime import datetime, timedelta, timezone

import aiohttp
import aiosqlite
from aiogram import Bot, Dispatcher
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import CommandStart
from aiogram.types import Message

API_URL = os.getenv("TODO_API_URL", "http://127.0.0.1:8001")
DB_PATH = os.getenv("TODO_DB_PATH", os.path.join(os.path.dirname(__file__), "data", "todo.db"))
TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
SECRET = os.getenv("TELEGRAM_BOT_SECRET", "")
PROXY = os.getenv("TELEGRAM_PROXY", "")

if not TOKEN or not SECRET:
    raise RuntimeError("TELEGRAM_BOT_TOKEN and TELEGRAM_BOT_SECRET are required")

bot = Bot(TOKEN, session=AiohttpSession(proxy=PROXY or None))
dp = Dispatcher()


@dp.message(CommandStart(deep_link=True))
async def start(message: Message):
    code = message.text.partition(" ")[2]
    if len(code) != 32:
        await message.answer("Откройте ссылку подключения из Todo.")
        return
    headers = {"X-Telegram-Bot-Secret": SECRET, "X-Telegram-Chat-Id": str(message.chat.id)}
    async with aiohttp.ClientSession() as session:
        async with session.post(f"{API_URL}/api/telegram-link/confirm", json={"code": code}, headers=headers) as response:
            if response.ok:
                await message.answer("Telegram подключён. Напоминания будут приходить сюда.")
            elif response.status == 409:
                await message.answer("Этот Telegram уже подключён к другому аккаунту Todo.")
            else:
                await message.answer("Код недействителен. Получите новый в Todo.")


async def send_due():
    now = datetime.now(timezone.utc)
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        rows = await (await db.execute("""
            SELECT ns.id, ns.notify_before_hours, t.title, t.deadline, tl.chat_id
            FROM notification_settings ns
            JOIN tasks t ON t.id=ns.task_id
            JOIN telegram_links tl ON tl.owner_id=ns.owner_id
            WHERE ns.telegram_notified=0 AND t.completed=0 AND t.deadline IS NOT NULL AND tl.chat_id IS NOT NULL
        """)).fetchall()
        for row in rows:
            deadline = datetime.fromisoformat(row["deadline"]).replace(tzinfo=timezone.utc)
            if deadline - timedelta(hours=row["notify_before_hours"]) > now:
                continue
            try:
                await bot.send_message(row["chat_id"], f"Напоминание: «{row['title']}» — менее {row['notify_before_hours']} ч")
                await db.execute("UPDATE notification_settings SET telegram_notified=1 WHERE id=?", (row["id"],))
            except Exception:
                pass
        overdue = await (await db.execute("""
            SELECT t.id, t.title, tl.chat_id FROM tasks t
            JOIN telegram_links tl ON tl.owner_id=t.owner_id
            WHERE t.completed=0 AND t.telegram_overdue_notified=0 AND t.deadline IS NOT NULL AND t.deadline <= ? AND tl.chat_id IS NOT NULL
        """, (now.replace(tzinfo=None).isoformat(timespec="seconds"),))).fetchall()
        for row in overdue:
            try:
                await bot.send_message(row["chat_id"], f"Дедлайн прошёл: «{row['title']}»")
                await db.execute("UPDATE tasks SET telegram_overdue_notified=1 WHERE id=?", (row["id"],))
            except Exception:
                pass
        await db.commit()


async def notifier():
    while True:
        await send_due()
        await asyncio.sleep(60)


async def main():
    asyncio.create_task(notifier())
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
