import hashlib
import hmac
import os
import secrets
import sqlite3
import string
import sys
import warnings
from contextlib import closing
from getpass import GetPassWarning, getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class DatabaseManager:
    # Сохраняем открытое соединение с базой для всех операций хранилища.
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    # Создаём таблицы для проверки входа и хранения записей, если их ещё нет.
    def init_database(self) -> None:
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS master_password (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS passwords (
                name TEXT PRIMARY KEY NOT NULL,
                login TEXT NOT NULL,
                encrypted_password BLOB NOT NULL
            );
        """)

    # Получаем хеш мастер-пароля или признак первого запуска.
    def get_master_hash(self) -> str | None:
        row = self.connection.execute(
            "SELECT password_hash FROM master_password WHERE id = 1"
        ).fetchone()
        return row[0] if row else None

    # Сохраняем хеш мастер-пароля при первоначальной настройке.
    def set_master_hash(self, password_hash: str) -> None:
        self.connection.execute(
            "INSERT INTO master_password (id, password_hash) VALUES (1, ?)",
            (password_hash,),
        )

    # Проверяем наличие записей, не извлекая их содержимое.
    def has_passwords(self) -> bool:
        row = self.connection.execute("SELECT 1 FROM passwords LIMIT 1").fetchone()
        return row is not None

    # Добавляем запись и возвращаем результат с учётом уникальности названия.
    def add_password(self, name: str, login: str, encrypted_password: bytes) -> bool:
        with self.connection:
            result = self.connection.execute(
                """
                INSERT INTO passwords (name, login, encrypted_password) VALUES (?, ?, ?)
                ON CONFLICT(name) DO NOTHING
                """,
                (name, login, encrypted_password),
            )
        return result.rowcount == 1

    # Получаем логин и зашифрованный пароль по названию.
    def get_password(self, name: str) -> tuple[str, bytes] | None:
        return self.connection.execute(
            "SELECT login, encrypted_password FROM passwords WHERE name = ?", (name,)
        ).fetchone()

    # Получаем названия и логины в алфавитном порядке для команды list.
    def list_passwords(self) -> list[tuple[str, str]]:
        return self.connection.execute(
            "SELECT name, login FROM passwords ORDER BY name"
        ).fetchall()

    # Удаляем запись по названию и сообщаем, была ли она найдена.
    def delete_password(self, name: str) -> bool:
        with self.connection:
            result = self.connection.execute(
                "DELETE FROM passwords WHERE name = ?", (name,)
            )
        return result.rowcount == 1


class EncryptionManager:
    # Загружаем локальный ключ или создаём его при настройке хранилища.
    def __init__(self, key_path: Path, *, first_run: bool) -> None:
        try:
            key = key_path.read_bytes()
        except FileNotFoundError:
            if not first_run:
                raise ValueError("Ключ .key отсутствует. Восстановите исходный файл.") from None
            key = Fernet.generate_key()
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(key)
        try:
            self.fernet = Fernet(key)
        except ValueError:
            raise ValueError("Ключ .key повреждён. Восстановите исходный файл.") from None

    # Шифруем пароль перед записью в базу.
    def encrypt(self, password: str) -> bytes:
        return self.fernet.encrypt(password.encode("utf-8"))

    # Восстанавливаем пароль из зашифрованной записи для показа в терминале.
    def decrypt(self, encrypted_password: bytes) -> str:
        return self.fernet.decrypt(encrypted_password).decode("utf-8")


class PasswordGenerator:
    GROUPS = (
        ("Заглавные латинские буквы", string.ascii_uppercase),
        ("Строчные латинские буквы", string.ascii_lowercase),
        ("Цифры", string.digits),
        ("Спецсимволы", string.punctuation),
    )

    # Запрашиваем параметры и создаём пароль с символами из каждой выбранной группы.
    def generate_interactive(self) -> str:
        show_heading("Генерация пароля")
        raw_length = input("Длина пароля (8-64, по умолчанию 16): ").strip()
        try:
            length = int(raw_length or "16")
        except ValueError:
            raise ValueError("Длина должна быть целым числом от 8 до 64.") from None
        if not 8 <= length <= 64:
            raise ValueError("Длина должна быть от 8 до 64.")

        groups = [chars for label, chars in self.GROUPS if ask_yes_no(label, default=True)]
        if not groups:
            raise ValueError("Выберите хотя бы одну группу символов.")
        if ask_yes_no("Исключить похожие символы (0, O, l, I)", default=False):
            excluded = str.maketrans("", "", "0OlI")
            groups = [group.translate(excluded) for group in groups]
        alphabet = "".join(groups)
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(length))
            if all(any(char in group for char in password) for group in groups):
                return password


# Обрабатываем подтверждение и принимаем ответ по умолчанию при нажатии Enter.
def ask_yes_no(prompt: str, *, default: bool) -> bool:
    hint = "[Y/n]" if default else "(y/N)"
    while True:
        answer = input(f"{prompt}? {hint}: ").strip().lower()
        if not answer:
            return default
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        print("Введите y (да) или n (нет).")


# Считываем пароль скрытым вводом и отклоняем пустое значение.
def read_password(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        password = getpass(prompt)
    if not password.strip():
        raise ValueError("Пароль не может быть пустым.")
    return password


# Вычисляем SHA-256-хеш для сохранения и проверки мастер-пароля.
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# Настраиваем первое хранилище или проверяем мастер-пароль перед открытием.
def unlock(database: DatabaseManager, key_path: Path) -> EncryptionManager:
    stored_hash = database.get_master_hash()
    if stored_hash is not None:
        print("Добро пожаловать!")
        entered_hash = hash_password(read_password("Введите мастер-пароль: "))
        if not hmac.compare_digest(stored_hash, entered_hash):
            raise ValueError("Неверный мастер-пароль.")
        encryption = EncryptionManager(key_path, first_run=False)
        print("Аутентификация успешна!")
        return encryption

    if database.has_passwords():
        raise ValueError("В базе есть записи, но отсутствует хеш мастер-пароля.")
    print("Добро пожаловать! Это ваш первый запуск.")
    print("Создайте мастер-пароль для доступа к приложению.")
    password_hash = hash_password(read_password("Введите мастер-пароль: "))
    confirmation_hash = hash_password(read_password("Повторите мастер-пароль: "))
    if not hmac.compare_digest(password_hash, confirmation_hash):
        raise ValueError("Мастер-пароли не совпадают.")

    with database.connection:
        # Блокировка записи не даёт двум запускам одновременно настроить хранилище.
        database.connection.execute("BEGIN IMMEDIATE")
        if database.get_master_hash() is not None:
            raise ValueError("Хранилище уже настроено. Запустите приложение повторно.")
        encryption = EncryptionManager(key_path, first_run=True)
        database.set_master_hash(password_hash)
    print("Мастер-пароль успешно создан!")
    return encryption


# Получаем непустое название или логин из терминала.
def read_required(prompt: str) -> str:
    value = input(prompt).strip()
    if not value:
        raise ValueError("Поле не может быть пустым.")
    return value


# Показываем результат генерации и объясняем, как скопировать пароль вручную.
def show_generated_password(password: str) -> None:
    print(f"\nСгенерированный пароль: {password}")
    print("Для копирования в буфер обмена выделите пароль и нажмите Ctrl+Shift+C в терминале VS Code.")


# Запрашиваем данные записи и сохраняем пароль в зашифрованном виде.
def add_entry(
    database: DatabaseManager, encryption: EncryptionManager, generator: PasswordGenerator
) -> None:
    name = read_required("Введите название/откуда (например, 'Google'): ")
    login = read_required("Введите логин: ")
    generate = ask_yes_no("Хотите сгенерировать пароль", default=False)
    if generate:
        password = generator.generate_interactive()
    else:
        password = read_password("Пароль записи: ")
    if not database.add_password(name, login, encryption.encrypt(password)):
        print("Запись с таким названием уже существует.")
        return
    if generate:
        show_generated_password(password)
    print(f"Пароль для «{name}» успешно добавлен!")


# Находим запись по названию и выводим логин и расшифрованный пароль.
def show_entry(database: DatabaseManager, encryption: EncryptionManager) -> None:
    name = read_required("Введите название записи: ")
    entry = database.get_password(name)
    if entry is None:
        print(f"Запись с названием '{name}' не найдена.")
        return
    login, encrypted_password = entry
    password = encryption.decrypt(encrypted_password)
    print(f"Логин: {login}\nПароль: {password}")


# Отделяем вывод выбранного действия от меню.
def show_heading(title: str) -> None:
    print(f"\n=== {title} ===")


# Принимаем команды и выполняем их до выхода из приложения.
def run_menu(database: DatabaseManager, encryption: EncryptionManager) -> None:
    generator = PasswordGenerator()
    actions = (
        ("add", "Добавить новый пароль"),
        ("get", "Получить пароль"),
        ("list", "Список всех паролей"),
        ("delete", "Удалить пароль"),
        ("new", "Сгенерировать пароль"),
        ("exit", "Выход"),
    )
    commands_by_number = {
        str(number): command for number, (command, _) in enumerate(actions, 1)
    }
    labels_by_command = dict(actions)
    labels_by_command["get"] = "Получение пароля"
    border = "=" * 50
    while True:
        print(f"\n{border}\n{'МЕНЕДЖЕР ПАРОЛЕЙ':^50}\n{border}")
        for number, (_, label) in enumerate(actions, 1):
            print(f"{number}. {label}")
        print(border)
        choice = input("Выберите действие (1–6): ").strip().lower()
        command = commands_by_number.get(choice, choice)
        try:
            if command in labels_by_command and command != "new":
                show_heading(labels_by_command[command])
            if command == "add":
                add_entry(database, encryption, generator)
            elif command == "get":
                show_entry(database, encryption)
            elif command == "list":
                entries = database.list_passwords()
                if not entries:
                    print("Хранилище пусто.")
                else:
                    name_width = max(len(name) for name, _ in entries)
                    rows = [
                        f"Название: {name:<{name_width}} | Логин: {login}"
                        for name, login in entries
                    ]
                    separator = "-" * max(50, max(map(len, rows)))
                    print(separator, *rows, separator, sep="\n")
            elif command == "delete":
                name = read_required("Название: ")
                if not ask_yes_no(f"Удалить запись «{name}»", default=False):
                    print("Удаление отменено.")
                elif database.delete_password(name):
                    print("Запись удалена.")
                else:
                    print("Запись не найдена.")
            elif command == "new":
                show_generated_password(generator.generate_interactive())
            elif command == "exit":
                return
            else:
                print("Введите номер действия от 1 до 6.")
                continue
        except InvalidToken:
            print("Не удалось расшифровать пароль. Проверьте ключ и целостность базы.")
        except ValueError as error:
            print(error)
        input("\nНажмите Enter для продолжения...")


# Открываем хранилище, запускаем меню и обрабатываем ошибки запуска.
def main() -> int:
    try:
        with closing(sqlite3.connect("passwords.db")) as connection:
            database = DatabaseManager(connection)
            database.init_database()
            encryption = unlock(database, Path(".key"))
            run_menu(database, encryption)
    except (EOFError, KeyboardInterrupt):
        print("\nРабота завершена.")
    except GetPassWarning:
        print("Скрытый ввод недоступен. Запустите программу в терминале.", file=sys.stderr)
        return 1
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error):
        print("Не удалось открыть, прочитать или сохранить хранилище.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
