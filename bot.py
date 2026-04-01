"""
Telegram inline bot: encrypt messages for contacts (public keys) or raw public keys.
NaCl sealed box — only the holder of the matching secret key can decrypt.
"""

from __future__ import annotations

import logging
import os
import uuid

from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InlineQueryResultArticle,
    InputTextMessageContent,
    Update,
)
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    InlineQueryHandler,
)

from crypto_util import (
    b64encode,
    encrypt_for_public_key,
    generate_keypair,
    parse_public_key,
    try_decrypt,
)
from storage import AddressBook

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

DB_PATH = os.environ.get("BOT_DB_PATH", "bot_data.sqlite3")
book = AddressBook(DB_PATH)

CIPHER_PREFIX = "🔐"


def _parse_inline_query(q: str) -> tuple[str, str | None, str | None]:
    """
    Returns (mode, contact_or_pk, message).
    mode: 'help' | 'encrypt_contact' | 'encrypt_pk' | 'invalid'
    """
    text = q.strip()
    if not text:
        return "help", None, None

    lower = text.lower()
    if lower in ("help", "?", "h"):
        return "help", None, None

    # pk|BASE64|message (three segments)
    if lower.startswith("pk|"):
        parts = text.split("|", 2)
        if len(parts) >= 3 and parts[1].strip() and parts[2].strip():
            return "encrypt_pk", parts[1].strip(), parts[2].strip()
        return "invalid", None, None

    # name|message (pipe allows spaces in message)
    if "|" in text:
        left, right = text.split("|", 1)
        left, right = left.strip(), right.strip()
        if left and right:
            return "encrypt_contact", left, right
        return "invalid", None, None

    # name message — first space separates contact name from message
    sp = text.find(" ")
    if sp > 0:
        name = text[:sp].strip()
        msg = text[sp + 1 :].strip()
        if name.lower() == "pk" and msg:
            sp2 = msg.find(" ")
            if sp2 > 0:
                b64k = msg[:sp2].strip()
                m = msg[sp2 + 1 :].strip()
                if b64k and m:
                    return "encrypt_pk", b64k, m
            return "invalid", None, None
        if name and msg:
            return "encrypt_contact", name, msg

    return "invalid", None, None


def _wrap_ciphertext(raw: bytes) -> str:
    return f"{CIPHER_PREFIX}{b64encode(raw)}"


async def inline_query(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.inline_query
    if not query:
        return
    user_id = query.from_user.id
    mode, a, b = _parse_inline_query(query.query or "")

    if mode == "help":
        await query.answer(
            [
                InlineQueryResultArticle(
                    id=str(uuid.uuid4()),
                    title="Шифрование в Telegram",
                    description="Формат: имя_контакта сообщение или имя|текст; pk|BASE64_ключа|текст",
                    input_message_content=InputTextMessageContent(
                        message_text=(
                            "🔐 Шифрованные сообщения\n\n"
                            "1. В личке с ботом: /generate — создать ключи, "
                            "/add имя публичный_ключ — добавить контакт.\n"
                            "2. В любом чате через inline: @бот имя ваше сообщение "
                            "или имя|сообщение.\n"
                            "3. Без контакта: pk|ПУБЛИЧНЫЙ_КЛЮЧ|сообщение\n\n"
                            "Получатель расшифровывает в личке: ответ на 🔐 и /decrypt."
                        ),
                    ),
                )
            ],
            cache_time=60,
            is_personal=True,
        )
        return

    if mode == "invalid":
        await query.answer(
            [
                InlineQueryResultArticle(
                    id=str(uuid.uuid4()),
                    title="Укажите контакт и текст",
                    description='Пример: alice Привет или alice|Привет',
                    input_message_content=InputTextMessageContent(
                        message_text="Задайте запрос: имя сообщение или имя|сообщение",
                    ),
                )
            ],
            cache_time=0,
            is_personal=True,
        )
        return

    message = b
    if not message:
        await query.answer([], cache_time=0, is_personal=True)
        return

    pub = None
    if mode == "encrypt_contact":
        assert a is not None
        pub = await book.get_contact_key(user_id, a)
        if pub is None:
            await query.answer(
                [
                    InlineQueryResultArticle(
                        id=str(uuid.uuid4()),
                        title=f"Нет контакта «{a}»",
                        description="Добавьте в личке: /add имя ключ",
                        input_message_content=InputTextMessageContent(
                            message_text=(
                                f"Контакт «{a}» не найден. В личке с ботом:\n"
                                f"/add {a} <публичный_ключ>"
                            ),
                        ),
                    )
                ],
                cache_time=0,
                is_personal=True,
            )
            return
    elif mode == "encrypt_pk":
        assert a is not None
        try:
            pub = parse_public_key(a)
        except ValueError:
            await query.answer(
                [
                    InlineQueryResultArticle(
                        id=str(uuid.uuid4()),
                        title="Неверный публичный ключ",
                        description="Ожидается Base64, 32 байта",
                        input_message_content=InputTextMessageContent(
                            message_text="Публичный ключ в формате Base64 (url-safe) неверен."
                        ),
                    )
                ],
                cache_time=0,
                is_personal=True,
            )
            return

    try:
        ct = encrypt_for_public_key(pub, message)
        out = _wrap_ciphertext(ct)
    except Exception as e:
        logger.exception("encrypt failed: %s", e)
        await query.answer([], cache_time=0, is_personal=True)
        return

    title = "Зашифрованное сообщение"
    await query.answer(
        [
            InlineQueryResultArticle(
                id=str(uuid.uuid4()),
                title=title,
                description=out[:120] + ("…" if len(out) > 120 else ""),
                input_message_content=InputTextMessageContent(message_text=out),
            )
        ],
        cache_time=0,
        is_personal=True,
    )


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        "Привет. Я храню вашу пару ключей и адресную книгу (публичные ключи контактов).\n\n"
        "Команды:\n"
        "/generate — создать новую пару ключей (старая заменится)\n"
        "/mykey — показать ваш публичный ключ (дайте контактам)\n"
        "/add <имя> <публичный_ключ> — добавить контакт\n"
        "/list — список контактов\n"
        "/remove <имя> — удалить контакт\n\n"
        "В любом чате: @имя_бота контакт сообщение — вставить зашифрованное сообщение.\n"
        "Расшифровка: ответьте на сообщение, начинающееся с 🔐, командой /decrypt",
    )


async def cmd_generate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    sk, pk = generate_keypair()
    await book.save_user_keys(update.effective_user.id, sk, pk)
    kb = InlineKeyboardMarkup(
        [[InlineKeyboardButton("Скопировать публичный ключ", callback_data="copy_pk")]]
    )
    await update.message.reply_text(
        "Создана новая пара ключей (Curve25519, sealed box).\n\n"
        f"Ваш **публичный** ключ (передавайте контактам):\n`{b64encode(pk)}`\n\n"
        "Приватный ключ хранится только у бота в базе — для расшифровки ответьте на 🔐 сообщение.",
        parse_mode="Markdown",
        reply_markup=kb,
    )


async def cmd_mykey(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    row = await book.get_user_keys(update.effective_user.id)
    if not row:
        await update.message.reply_text("Ключей ещё нет. Сначала /generate")
        return
    _, pk = row
    await update.message.reply_text(
        f"Ваш публичный ключ:\n`{b64encode(pk)}`",
        parse_mode="Markdown",
    )


async def cmd_add(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    args = context.args or []
    if len(args) < 2:
        await update.message.reply_text("Использование: /add имя публичный_ключ_base64")
        return
    name = args[0]
    key_str = "".join(args[1:])
    try:
        pk = parse_public_key(key_str)
    except ValueError as e:
        await update.message.reply_text(f"Неверный ключ: {e}")
        return
    try:
        await book.add_contact(update.effective_user.id, name, pk)
    except ValueError as e:
        await update.message.reply_text(str(e))
        return
    await update.message.reply_text(f"Контакт «{name.strip()}» сохранён.")


async def cmd_list(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    rows = await book.list_contacts(update.effective_user.id)
    if not rows:
        await update.message.reply_text("Адресная книга пуста. /add имя ключ")
        return
    lines = [f"• {n}: `{b64encode(pk)}`" for n, pk in rows]
    await update.message.reply_text(
        "**Контакты:**\n" + "\n".join(lines),
        parse_mode="Markdown",
    )


async def cmd_remove(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    args = context.args or []
    if not args:
        await update.message.reply_text("Использование: /remove имя")
        return
    name = " ".join(args)
    ok = await book.delete_contact(update.effective_user.id, name)
    if ok:
        await update.message.reply_text(f"Удалено: {name.strip()}")
    else:
        await update.message.reply_text("Контакт не найден.")


async def cmd_decrypt(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    row = await book.get_user_keys(update.effective_user.id)
    if not row:
        await update.message.reply_text("Сначала /generate чтобы сохранить ключ расшифровки.")
        return
    sk, _ = row
    text = _extract_cipher_from_reply(update.message)
    if not text:
        await update.message.reply_text(
            "Ответьте этой командой на сообщение, которое начинается с 🔐"
        )
        return
    try:
        plain = try_decrypt(sk, text)
    except ValueError as e:
        await update.message.reply_text(str(e))
        return
    await update.message.reply_text(f"Расшифровано:\n{plain}")


def _extract_cipher_from_reply(message) -> str | None:
    if message.reply_to_message and message.reply_to_message.text:
        t = message.reply_to_message.text.strip()
        if t.startswith(CIPHER_PREFIX):
            return t[len(CIPHER_PREFIX) :].strip()
    if message.text:
        own = message.text.strip()
        if own.startswith(CIPHER_PREFIX):
            return own[len(CIPHER_PREFIX) :].strip()
    return None


async def on_copy_pk_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    if not q or not q.from_user:
        return
    row = await book.get_user_keys(q.from_user.id)
    await q.answer()
    if not row:
        await q.message.reply_text("Ключей нет. /generate")
        return
    _, pk = row
    await q.message.reply_text(
        f"Публичный ключ:\n`{b64encode(pk)}`",
        parse_mode="Markdown",
    )


def main() -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN")

    async def post_init(app: Application) -> None:
        await book.init()

    app = (
        Application.builder()
        .token(token)
        .post_init(post_init)
        .build()
    )
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("generate", cmd_generate))
    app.add_handler(CommandHandler("mykey", cmd_mykey))
    app.add_handler(CommandHandler("add", cmd_add))
    app.add_handler(CommandHandler("list", cmd_list))
    app.add_handler(CommandHandler("remove", cmd_remove))
    app.add_handler(CommandHandler("decrypt", cmd_decrypt))
    app.add_handler(CallbackQueryHandler(on_copy_pk_callback, pattern=r"^copy_pk$"))
    app.add_handler(InlineQueryHandler(inline_query))

    logger.info("Bot starting…")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
