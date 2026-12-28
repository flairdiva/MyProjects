from __future__ import annotations

import argparse
import base64
import copy
import ctypes
import hashlib
import hmac
import http.server
import json
import logging
import os
import re
import secrets
import threading
import time
from getpass import getpass
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit


BASE_DIR = Path(__file__).resolve().parent
DATASTORE_PATH = Path(os.environ.get("FLAIRS_DATASTORE", BASE_DIR / "datastore.json"))
HOST = os.environ.get("FLAIRS_HOST", "127.0.0.1")
PORT = int(os.environ.get("FLAIRS_PORT", "8000"))
SESSION_SECONDS = 12 * 60 * 60
PASSWORD_ITERATIONS = 600_000
MAX_REQUEST_BYTES = 5 * 1024 * 1024
MAX_PATH_PARTS = 32
DUMMY_PIN_SALT = secrets.token_bytes(16)
DUMMY_PIN_HASH = hashlib.pbkdf2_hmac(
    "sha256", b"nonexistent-account", DUMMY_PIN_SALT, PASSWORD_ITERATIONS
)
SESSION_LOCK = threading.RLock()
DATA_LOCK = threading.RLock()
SESSIONS: dict[str, tuple[str, float]] = {}
SESSION_ACKS: dict[str, set[str]] = {}
LOGIN_ATTEMPTS: dict[tuple[str, str], list[float]] = {}
ALLOWED_ORIGINS = {
    origin.strip().rstrip("/")
    for origin in os.environ.get(
        "FLAIRS_ALLOWED_ORIGINS",
        "https://flairdiva.github.io,https://desktop-o9u2dnb.tailbc11c8.ts.net",
    ).split(",")
    if origin.strip()
}


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(value: bytes, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Recoverable PIN storage requires Windows DPAPI.")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    input_buffer = ctypes.create_string_buffer(value)
    input_blob = DataBlob(
        len(value),
        ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_ubyte)),
    )
    output_blob = DataBlob()
    flags = 0x1

    if decrypt:
        succeeded = crypt32.CryptUnprotectData(
            ctypes.byref(input_blob),
            None,
            None,
            None,
            None,
            flags,
            ctypes.byref(output_blob),
        )
    else:
        succeeded = crypt32.CryptProtectData(
            ctypes.byref(input_blob),
            None,
            None,
            None,
            None,
            flags,
            ctypes.byref(output_blob),
        )

    if not succeeded:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))


def protect_pin(pin: str) -> str:
    return b64encode(dpapi(pin.encode("utf-8"), decrypt=False))


def reveal_pin(value: str) -> str:
    return dpapi(b64decode(value), decrypt=True).decode("utf-8")


def make_password_record(pin: str) -> dict[str, str]:
    if not re.fullmatch(r"\d{4}", pin):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Account PIN must contain exactly four digits.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return {
        "_pin_salt": b64encode(salt),
        "_pin_hash": b64encode(digest),
        "_pin_protected": protect_pin(pin),
    }


def verify_pin(user: dict[str, Any], pin: str) -> bool:
    has_record = True
    try:
        salt = b64decode(user["_pin_salt"])
        expected = b64decode(user["_pin_hash"])
    except (KeyError, ValueError, TypeError):
        salt = DUMMY_PIN_SALT
        expected = DUMMY_PIN_HASH
        has_record = False
    actual = hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return has_record and hmac.compare_digest(actual, expected)


def blank_store() -> dict[str, Any]:
    return {
        "portal": {"events": {}, "communityEvents": {}, "users": {}},
        "blog": {"blog": {}},
    }


def normalize_user(
    username: str,
    value: Any,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z0-9 _.-]{1,64}", username.lower()):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Account username contains unsupported characters.")
    if not isinstance(value, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Invalid account data for {username}.")
    user = copy.deepcopy(value)
    pin = user.pop("pin", None)
    for key in ("_pin_hash", "_pin_salt", "_pin_protected"):
        user.pop(key, None)

    if pin is not None:
        pin = str(pin)
        if not pin or len(pin) > 128:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Account PIN is invalid.")
        user.update(make_password_record(pin))
    elif previous:
        for key in ("_pin_hash", "_pin_salt", "_pin_protected"):
            if key in previous:
                user[key] = previous[key]

    if not user.get("_pin_hash") or not user.get("_pin_salt"):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Account {username} needs a PIN.")
    return user


def load_store() -> dict[str, Any]:
    if not DATASTORE_PATH.exists() or DATASTORE_PATH.stat().st_size == 0:
        store = blank_store()
        save_store(store)
        return store

    try:
        raw = json.loads(DATASTORE_PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Unable to load datastore {DATASTORE_PATH}: {error}") from error
    if not isinstance(raw, dict):
        raise RuntimeError("Datastore root must be a JSON object.")

    store = blank_store()
    for database in ("portal", "blog"):
        value = raw.get(database, {})
        if isinstance(value, dict):
            store[database].update(value)
    users = store["portal"].get("users", {})
    if not isinstance(users, dict):
        raise RuntimeError("Datastore portal.users must be an object.")
    normalized_users: dict[str, Any] = {}
    changed = False
    for username, user in users.items():
        if not isinstance(user, dict):
            continue
        if "pin" in user:
            normalized_users[username] = normalize_user(username, user)
            changed = True
        else:
            normalized_users[username] = user
    store["portal"]["users"] = normalized_users
    if changed:
        save_store(store)
    return store


def save_store(store: dict[str, Any]) -> None:
    DATASTORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = DATASTORE_PATH.with_name(DATASTORE_PATH.name + ".tmp")
    encoded = json.dumps(store, ensure_ascii=False, indent=2, allow_nan=False)
    with temporary_path.open("w", encoding="utf-8", newline="\n") as output:
        output.write(encoded)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary_path, DATASTORE_PATH)


STORE = load_store()


def truthy(value: Any) -> bool:
    return value is True or value == "true"


def has_admin(users: dict[str, Any]) -> bool:
    return any(
        isinstance(user, dict)
        and truthy(user.get("admin"))
        and bool(user.get("_pin_hash"))
        and bool(user.get("_pin_salt"))
        for user in users.values()
    )


def clean_user(
    username: str,
    user: dict[str, Any],
    viewer: str | None,
    viewer_is_admin: bool,
) -> dict[str, Any]:
    if viewer_is_admin:
        visible = {
            key: copy.deepcopy(value)
            for key, value in user.items()
            if not key.startswith("_")
        }
        protected = user.get("_pin_protected")
        if isinstance(protected, str):
            visible["pin"] = reveal_pin(protected)
        return visible

    if username != viewer:
        return {"canEdit": user.get("canEdit", True)}

    allowed = {
        "admin",
        "canEdit",
        "landingPage",
        "warning",
        "notice",
        "ban",
    }
    return {key: copy.deepcopy(value) for key, value in user.items() if key in allowed}


def token_for(handler: "HubHandler") -> str | None:
    authorization = handler.headers.get("Authorization", "")
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() == "bearer" and value:
        return value
    return None


def session_user(handler: "HubHandler") -> tuple[str, dict[str, Any]] | None:
    token = token_for(handler)
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = time.time()
    with SESSION_LOCK:
        session = SESSIONS.get(token_hash)
        if not session:
            return None
        username, expires = session
        if expires <= now:
            SESSIONS.pop(token_hash, None)
            return None
    with DATA_LOCK:
        user = STORE["portal"].get("users", {}).get(username)
        ban = user.get("ban") if isinstance(user, dict) else None
        if not isinstance(user, dict) or (
            isinstance(ban, dict) and truthy(ban.get("active"))
        ):
            with SESSION_LOCK:
                SESSIONS.pop(token_hash, None)
                SESSION_ACKS.pop(token_hash, None)
            return None
        visible_user = copy.deepcopy(user)
    with SESSION_LOCK:
        acknowledged = SESSION_ACKS.get(token_hash, set()).copy()
    for field in acknowledged:
        visible_user.pop(field, None)
    return username, visible_user


def parse_path(value: str) -> list[str]:
    parts = [part for part in value.strip("/").split("/") if part]
    if len(parts) > MAX_PATH_PARTS or any(
        part in {".", ".."} or "\x00" in part or len(part) > 256 for part in parts
    ):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid data path.")
    return parts


def get_at_path(root: Any, parts: list[str]) -> Any:
    current = root
    for part in parts:
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def set_at_path(root: dict[str, Any], parts: list[str], value: Any) -> None:
    if not parts:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Cannot replace the database root this way.")
    current = root
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    if value is None:
        current.pop(parts[-1], None)
    else:
        current[parts[-1]] = value


def request_json(handler: "HubHandler") -> Any:
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError as error:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid request length.") from error
    if length <= 0 or length > MAX_REQUEST_BYTES:
        raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request is empty or too large.")
    try:
        value = json.loads(handler.rfile.read(length).decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Request body must be valid JSON.") from error
    return value


def check_origin(handler: "HubHandler") -> None:
    origin = handler.headers.get("Origin")
    if origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
        raise ApiError(HTTPStatus.FORBIDDEN, "This website is not allowed to use the API.")


def require_session(handler: "HubHandler") -> tuple[str, dict[str, Any]]:
    current = session_user(handler)
    if current is None:
        raise ApiError(HTTPStatus.UNAUTHORIZED, "Please log in.")
    return current


def require_admin(handler: "HubHandler") -> tuple[str, dict[str, Any]]:
    username, user = require_session(handler)
    if not truthy(user.get("admin")):
        raise ApiError(HTTPStatus.FORBIDDEN, "Administrator access is required.")
    return username, user


def read_data(handler: "HubHandler", query: dict[str, list[str]]) -> Any:
    database = query.get("database", ["portal"])[0]
    if database not in {"portal", "blog"}:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
    parts = parse_path(query.get("path", [""])[0])
    profile = query.get("profile", [""])[0].strip().lower()
    current = session_user(handler)
    username = current[0] if current else None
    user = current[1] if current else {}
    is_admin = truthy(user.get("admin"))

    if not current:
        if database == "portal" and parts and parts[0] == "communityEvents":
            pass
        elif database == "portal" and parts == ["events"] and profile:
            pass
        else:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Please log in.")
    elif not is_admin:
        root_name = parts[0] if parts else ""
        if database == "blog":
            if root_name != "blog":
                raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
        elif root_name not in {"events", "communityEvents", "users"}:
            raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")

    with DATA_LOCK:
        value = copy.deepcopy(get_at_path(STORE[database], parts))

    if database == "portal" and parts and parts[0] == "users":
        if len(parts) == 1 and isinstance(value, dict):
            value = {
                name: clean_user(name, account, username, is_admin)
                for name, account in value.items()
                if isinstance(account, dict)
            }
            if not is_admin and username and username in value:
                value[username] = clean_user(username, user, username, False)
        elif len(parts) >= 2 and isinstance(value, dict):
            account = user if not is_admin and parts[1] == username else value
            value = clean_user(parts[1], account, username, is_admin)
            if len(parts) > 2:
                value = get_at_path(value, parts[2:]) if isinstance(value, dict) else None

    if database == "portal" and parts == ["events"] and not current and profile:
        if not re.fullmatch(r"[a-z0-9 _.-]{1,64}", profile):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid profile name.")
        value = {
            event_id: event
            for event_id, event in (value or {}).items()
            if isinstance(event, dict)
            and str(event.get("user", "")).lower() == profile
        }

    if database == "portal" and not parts:
        if not is_admin:
            raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
        value = {
            "events": get_at_path(STORE["portal"], ["events"]),
            "communityEvents": get_at_path(STORE["portal"], ["communityEvents"]),
            "users": {
                name: clean_user(name, account, username, True)
                for name, account in STORE["portal"].get("users", {}).items()
                if isinstance(account, dict)
            },
        }
    if database == "blog" and not parts and not is_admin:
        raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
    return value


def validate_payload_size(payload: Any) -> None:
    try:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Request contains unsupported JSON values.") from error
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request is too large.")


def authorize_write(
    database: str,
    parts: list[str],
    value: Any,
    remove: bool,
    current: tuple[str, dict[str, Any]] | None,
) -> tuple[str | None, bool]:
    if database not in {"portal", "blog"}:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database write.")
    if current is None:
        raise ApiError(HTTPStatus.UNAUTHORIZED, "Please log in.")
    username, user = current
    is_admin = truthy(user.get("admin"))
    if not parts:
        if not is_admin:
            raise ApiError(HTTPStatus.FORBIDDEN, "Administrator access is required.")
        return username, True
    root = parts[0]

    if is_admin:
        return username, True
    if database == "blog" or root == "communityEvents":
        raise ApiError(HTTPStatus.FORBIDDEN, "Administrator access is required.")
    if database != "portal":
        raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
    if root == "users":
        raise ApiError(HTTPStatus.FORBIDDEN, "Only administrators can change account data.")
    if root != "events":
        raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
    if not truthy(user.get("canEdit", True)):
        raise ApiError(HTTPStatus.FORBIDDEN, "This account cannot edit calendar events.")
    if len(parts) < 2:
        raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
    return username, False


def mutate(
    database: str,
    parts: list[str],
    value: Any,
    remove: bool,
    current: tuple[str, dict[str, Any]] | None,
) -> None:
    global STORE
    username, is_admin = authorize_write(database, parts, value, remove, current)
    if not remove:
        validate_payload_size(value)
    with DATA_LOCK:
        updated = copy.deepcopy(STORE)
        root = updated[database]

        if not parts and is_admin:
            if remove or not isinstance(value, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database import.")
            if database == "portal":
                previous_users = STORE["portal"].get("users", {})
                imported_users = value.get("users", {})
                if not isinstance(imported_users, dict):
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Imported account data is invalid.")
                imported_portal = copy.deepcopy(value)
                imported_portal["users"] = {
                    str(name).strip().lower(): normalize_user(
                        str(name).strip().lower(),
                        account,
                        previous_users.get(str(name).strip().lower())
                        if isinstance(previous_users, dict)
                        else None,
                    )
                    for name, account in imported_users.items()
                }
                updated["portal"] = imported_portal
            else:
                updated["blog"] = copy.deepcopy(value)
        elif database == "portal" and parts[0] == "users" and is_admin:
            if len(parts) == 1:
                if remove or not isinstance(value, dict):
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid account collection.")
                old_users = STORE["portal"].get("users", {})
                root["users"] = {
                    str(name).lower(): normalize_user(
                        str(name).lower(),
                        account,
                        old_users.get(str(name).lower()) if isinstance(old_users, dict) else None,
                    )
                    for name, account in value.items()
                }
            elif len(parts) == 2:
                name = parts[1].lower()
                if remove:
                    root["users"].pop(name, None)
                else:
                    root["users"][name] = normalize_user(
                        name, value, root["users"].get(name)
                    )
            elif len(parts) == 3 and parts[2] == "pin":
                account = root["users"].get(parts[1].lower())
                if not isinstance(account, dict) or remove or value is None:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid account PIN update.")
                account.update(make_password_record(str(value)))
            elif len(parts) >= 3:
                name = parts[1].lower()
                account = root["users"].get(name)
                if not isinstance(account, dict):
                    raise ApiError(HTTPStatus.NOT_FOUND, "Account not found.")
                public_account = {
                    key: copy.deepcopy(item)
                    for key, item in account.items()
                    if not key.startswith("_pin_")
                }
                if remove:
                    target = public_account
                    for part in parts[2:-1]:
                        target = target.setdefault(part, {})
                    target.pop(parts[-1], None)
                else:
                    set_at_path(public_account, parts[2:], value)
                root["users"][name] = normalize_user(name, public_account, account)
        elif database == "portal" and parts[0] == "events" and not is_admin:
            event_id = parts[1]
            existing = root.get("events", {}).get(event_id)
            if remove:
                if not isinstance(existing, dict) or str(existing.get("user", "")).lower() != username:
                    raise ApiError(HTTPStatus.FORBIDDEN, "You can only remove your own events.")
                if len(parts) != 2:
                    raise ApiError(HTTPStatus.FORBIDDEN, "Access denied.")
                root["events"].pop(event_id, None)
            else:
                if len(parts) != 2 or not isinstance(value, dict):
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid event update.")
                event = copy.deepcopy(value)
                if existing and str(existing.get("user", "")).lower() != username:
                    raise ApiError(HTTPStatus.FORBIDDEN, "You can only edit your own events.")
                if event.get("user") not in (None, username):
                    raise ApiError(HTTPStatus.FORBIDDEN, "An event cannot be assigned to another user.")
                event["user"] = username
                root["events"][event_id] = event
        elif remove:
            target = root
            for part in parts[:-1]:
                if not isinstance(target, dict) or part not in target:
                    target = None
                    break
                target = target[part]
            if isinstance(target, dict):
                target.pop(parts[-1], None)
        else:
            if parts[0] == "users" and len(parts) >= 2:
                name = parts[1].lower()
                account = root.get("users", {}).get(name)
                if not isinstance(account, dict):
                    raise ApiError(HTTPStatus.NOT_FOUND, "Account not found.")
                public_account = {
                    key: copy.deepcopy(item)
                    for key, item in account.items()
                    if not key.startswith("_pin_")
                }
                set_at_path(public_account, parts[2:], value)
                root["users"][name] = normalize_user(name, public_account, account)
            else:
                set_at_path(root, parts, value)

        users = updated["portal"].get("users", {})
        if not isinstance(users, dict) or not has_admin(users):
            raise ApiError(HTTPStatus.CONFLICT, "The datastore must retain an administrator account.")
        save_store(updated)
        STORE = updated


def import_backup(handler: "HubHandler", backup: Any) -> None:
    global STORE
    require_admin(handler)
    if (
        not isinstance(backup, dict)
        or backup.get("format") != "flairs-hub-backup"
        or backup.get("version") != 1
        or not isinstance(backup.get("databases"), dict)
    ):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid Flairs Hub backup.")
    databases = backup["databases"]
    portal = databases.get("portal")
    blog = databases.get("blog")
    if not isinstance(portal, dict) or not isinstance(blog, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Backup databases must be JSON objects.")
    validate_payload_size({"portal": portal, "blog": blog})
    users = portal.get("users")
    if not isinstance(users, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Backup account data is invalid.")

    normalized_users = {}
    for name, account in users.items():
        username = str(name).strip().lower()
        normalized_users[username] = normalize_user(username, account)
    if not has_admin(normalized_users):
        raise ApiError(HTTPStatus.BAD_REQUEST, "The backup must contain an administrator account.")

    updated = {
        "portal": copy.deepcopy(portal),
        "blog": copy.deepcopy(blog),
    }
    updated["portal"]["users"] = normalized_users
    with DATA_LOCK:
        save_store(updated)
        STORE = updated
    with SESSION_LOCK:
        SESSIONS.clear()
        SESSION_ACKS.clear()


def bootstrap_admin(username: str) -> None:
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9 _.-]{1,64}", username):
        raise SystemExit("Admin username must use letters, numbers, spaces, dot, underscore, or hyphen.")
    with DATA_LOCK:
        users = STORE["portal"].get("users", {})
        if users:
            raise SystemExit("Bootstrap is only allowed while the datastore has no accounts.")
        first_pin = getpass("Choose the initial administrator PIN: ")
        second_pin = getpass("Confirm administrator PIN: ")
        if not re.fullmatch(r"\d{4}", first_pin):
            raise SystemExit("Administrator PIN must contain exactly four digits.")
        if first_pin != second_pin:
            raise SystemExit("PIN did not match.")
        STORE["portal"]["users"][username] = {
            "admin": True,
            "canEdit": True,
            "landingPage": "users",
            **make_password_record(first_pin),
        }
        save_store(STORE)
    print(f"Created initial administrator account: {username}")


class HubHandler(http.server.BaseHTTPRequestHandler):
    server_version = "FlairsHubAPI"
    sys_version = ""

    def end_headers(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin.rstrip("/") in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        logging.info("%s %s", self.client_address[0], urlsplit(self.path).path)

    def send_json(self, status: HTTPStatus, value: Any) -> None:
        body = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, error: ApiError) -> None:
        self.send_json(error.status, {"error": error.message})

    def do_OPTIONS(self) -> None:
        try:
            check_origin(self)
            if not self.headers.get("Origin"):
                raise ApiError(HTTPStatus.FORBIDDEN, "Origin is required.")
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
        except ApiError as error:
            self.send_error_json(error)

    def do_GET(self) -> None:
        try:
            check_origin(self)
            route = urlsplit(self.path)
            if route.path == "/":
                self.send_json(
                    HTTPStatus.OK,
                    {"service": "Flairs Hub API", "status": "ready"},
                )
            elif route.path == "/api/session":
                current = session_user(self)
                if current is None:
                    self.send_json(HTTPStatus.OK, {"authenticated": False})
                else:
                    username, user = current
                    self.send_json(
                        HTTPStatus.OK,
                        {
                            "authenticated": True,
                            "username": username,
                            "user": clean_user(username, user, username, truthy(user.get("admin"))),
                        },
                    )
            elif route.path == "/api/data":
                value = read_data(self, parse_qs(route.query))
                self.send_json(HTTPStatus.OK, {"value": value, "exists": value is not None})
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except ApiError as error:
            self.send_error_json(error)
        except Exception:
            logging.exception("API read failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to read data."})

    def do_POST(self) -> None:
        try:
            check_origin(self)
            route = urlsplit(self.path)
            payload = request_json(self)
            if route.path == "/api/login":
                self.handle_login(payload)
            elif route.path == "/api/admin/import":
                import_backup(self, payload)
                self.send_json(HTTPStatus.OK, {"ok": True})
            elif route.path == "/api/acknowledge":
                current = require_session(self)
                kind = payload.get("kind") if isinstance(payload, dict) else None
                if kind not in {"warning", "notice"}:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid acknowledgement.")
                token = token_for(self)
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                with SESSION_LOCK:
                    SESSION_ACKS.setdefault(token_hash, set()).add(kind)
                self.send_json(HTTPStatus.OK, {"ok": True})
            elif route.path == "/api/logout":
                token = token_for(self)
                if token:
                    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                    with SESSION_LOCK:
                        SESSIONS.pop(token_hash, None)
                        SESSION_ACKS.pop(token_hash, None)
                self.send_json(HTTPStatus.OK, {"ok": True})
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except ApiError as error:
            self.send_error_json(error)
        except Exception:
            logging.exception("API request failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Request failed."})

    def handle_login(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid login request.")
        username = str(payload.get("username", "")).strip().lower()
        pin = str(payload.get("password", ""))
        if not re.fullmatch(r"[a-z0-9 _.-]{1,64}", username) or not pin or len(pin) > 128:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Invalid username or PIN.")

        address = self.client_address[0]
        key = (address, username)
        now = time.time()
        with SESSION_LOCK:
            expired = [
                token_hash
                for token_hash, (_, expires) in SESSIONS.items()
                if expires <= now
            ]
            for token_hash in expired:
                SESSIONS.pop(token_hash, None)
                SESSION_ACKS.pop(token_hash, None)
            attempts = [stamp for stamp in LOGIN_ATTEMPTS.get(key, []) if now - stamp < 300]
            LOGIN_ATTEMPTS[key] = attempts
            if len(attempts) >= 10:
                raise ApiError(HTTPStatus.TOO_MANY_REQUESTS, "Too many login attempts. Try again later.")
        with DATA_LOCK:
            account = STORE["portal"].get("users", {}).get(username)
            valid_pin = verify_pin(account if isinstance(account, dict) else {}, pin)
            valid = isinstance(account, dict) and valid_pin
            ban = account.get("ban") if isinstance(account, dict) else None
            if isinstance(ban, dict) and truthy(ban.get("active")):
                valid = False
            if valid and not (
                truthy(account.get("admin"))
                or account.get("canEdit") in (None, True, "true")
            ):
                valid = False
            if valid:
                account = copy.deepcopy(account)
        if not valid:
            with SESSION_LOCK:
                LOGIN_ATTEMPTS.setdefault(key, []).append(now)
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Invalid username or PIN.")

        with SESSION_LOCK:
            LOGIN_ATTEMPTS.pop(key, None)
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with SESSION_LOCK:
            SESSIONS[token_hash] = (username, time.time() + SESSION_SECONDS)
            SESSION_ACKS[token_hash] = set()
        self.send_json(
            HTTPStatus.OK,
            {
                "token": token,
                "username": username,
                "user": clean_user(username, account, username, truthy(account.get("admin"))),
            },
        )

    def do_PUT(self) -> None:
        try:
            check_origin(self)
            payload = request_json(self)
            if not isinstance(payload, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid write request.")
            database = payload.get("database", "portal")
            parts = parse_path(str(payload.get("path", "")))
            if database not in {"portal", "blog"}:
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
            mutate(database, parts, payload.get("value"), False, session_user(self))
            self.send_json(HTTPStatus.OK, {"ok": True})
        except ApiError as error:
            self.send_error_json(error)
        except Exception:
            logging.exception("Data write failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to save data."})

    def do_DELETE(self) -> None:
        try:
            check_origin(self)
            payload = request_json(self)
            if not isinstance(payload, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid delete request.")
            database = payload.get("database", "portal")
            parts = parse_path(str(payload.get("path", "")))
            if database not in {"portal", "blog"}:
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
            mutate(database, parts, None, True, session_user(self))
            self.send_json(HTTPStatus.OK, {"ok": True})
        except ApiError as error:
            self.send_error_json(error)
        except Exception:
            logging.exception("Data delete failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to delete data."})


def main() -> None:
    parser = argparse.ArgumentParser(description="Flairs Hub private JSON API server")
    parser.add_argument(
        "--bootstrap-admin",
        metavar="USERNAME",
        help="Create the first administrator account in an empty datastore.",
    )
    args = parser.parse_args()
    if args.bootstrap_admin:
        bootstrap_admin(args.bootstrap_admin)
        return

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    server = http.server.ThreadingHTTPServer((HOST, PORT), HubHandler)
    logging.info("Flairs Hub API listening on http://%s:%s", HOST, PORT)
    logging.info("Datastore: %s", DATASTORE_PATH)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Server stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()