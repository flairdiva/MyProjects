"""Local server for Flairs Project Hub.

Run ``python servervariant.py`` and open http://127.0.0.1:8000. On first run,
the server creates an administrator and prints its generated password once.
Set FLAIRS_ADMIN_USERNAME and FLAIRS_ADMIN_PASSWORD before first run to choose
the initial credentials. Import a Firestore backup after logging in as admin.
PINs are hashed for login and DPAPI-protected for admin-only management display.
The server binds to loopback, and datastore.json is never served to browsers.
"""

from __future__ import annotations

import base64
import copy
import ctypes
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from ctypes import wintypes
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


BASE_DIR = Path(__file__).resolve().parent
DATASTORE_PATH = Path(
    os.environ.get("FLAIRS_DATASTORE", str(BASE_DIR / "datastore.json"))
).expanduser()
HOST = "127.0.0.1"
PORT = int(os.environ.get("FLAIRS_PORT", "8000"))
SESSION_COOKIE = "flairs_session"
SESSION_SECONDS = 12 * 60 * 60
PASSWORD_ITERATIONS = 600_000
MAX_REQUEST_BYTES = 12 * 1024 * 1024
ALLOWED_STATIC_SUFFIXES = {
    ".avif", ".gif", ".ico", ".jpeg", ".jpg", ".mp3", ".mp4",
    ".png", ".svg", ".webm", ".webp", ".woff", ".woff2",
}
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,48}$")
PRIVATE_USER_FIELDS = {
    "_password_hash",
    "_password_salt",
    "_password_encrypted",
    "pin",
}

DATA_LOCK = threading.RLock()
SESSION_LOCK = threading.Lock()
SESSIONS: dict[str, tuple[str, float]] = {}
LOGIN_ATTEMPTS: dict[tuple[str, str], list[float]] = {}
STORE: dict[str, Any] = {"portal": {}, "blog": {}}

FIREBASE_SCRIPT_TAGS = """    <!-- Firebase SDK (Modular compatibility scripts) -->
    <script src="https://www.gstatic.com/firebasejs/10.8.0/firebase-app-compat.js"></script>
    <script src="https://www.gstatic.com/firebasejs/10.8.0/firebase-database-compat.js"></script>"""

LOCAL_DATABASE_ADAPTER = r"""    <script>
        class LocalSnapshot {
            constructor(value) { this.value = value; }
            val() { return this.value; }
            exists() { return this.value !== null && this.value !== undefined; }
        }

        async function localDataRequest(database, path, method = 'GET', value) {
            const query = `database=${encodeURIComponent(database)}&path=${encodeURIComponent(path)}`;
            const options = { method, credentials: 'same-origin', headers: {} };
            if (method === 'GET') {
                const response = await fetch(`/api/data?${query}`, options);
                const result = await response.json();
                if (!response.ok) {
                    const error = new Error(result.error || 'Unable to read data');
                    error.status = response.status;
                    throw error;
                }
                return new LocalSnapshot(result.value);
            }
            options.headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify({ database, path, value });
            const response = await fetch('/api/data', options);
            const result = await response.json();
            if (!response.ok) {
                const error = new Error(result.error || 'Unable to save data');
                error.status = response.status;
                throw error;
            }
            return result;
        }

        window.listenAdminUserData = callback => {
            let active = true;
            let loading = false;
            let previousValue;
            const refresh = async () => {
                if (!active || loading) return;
                loading = true;
                try {
                    const response = await fetch('/api/admin/management-users', {
                        credentials: 'same-origin'
                    });
                    const result = await response.json();
                    if (!response.ok) {
                        const error = new Error(result.error || 'Unable to read account data');
                        error.status = response.status;
                        throw error;
                    }
                    if (!active) return;
                    const serialized = JSON.stringify(result.value);
                    if (serialized !== previousValue) {
                        previousValue = serialized;
                        callback(new LocalSnapshot(result.value));
                    }
                } catch (error) {
                    if (!active) return;
                    console.error('Unable to load administrator account data:', error);
                    const tableBody = document.getElementById('userTableBody');
                    if (tableBody && previousValue === undefined) {
                        const row = document.createElement('tr');
                        const cell = document.createElement('td');
                        cell.colSpan = 8;
                        cell.textContent = error.message || 'Unable to load administrator account data.';
                        row.appendChild(cell);
                        tableBody.replaceChildren(row);
                    }
                } finally {
                    loading = false;
                }
            };
            refresh();
            const timer = window.setInterval(refresh, 2000);
            return () => {
                active = false;
                previousValue = undefined;
                window.clearInterval(timer);
            };
        };

        class LocalReference {
            constructor(database, path) {
                this.database = database;
                this.path = path.replace(/^\/+|\/+$/g, '');
                this.key = this.path ? this.path.split('/').pop() : null;
            }
            child(path) {
                return new LocalReference(this.database, [this.path, path].filter(Boolean).join('/'));
            }
            once(eventName) {
                if (eventName !== 'value') return Promise.reject(new Error('Unsupported data event'));
                return localDataRequest(this.database, this.path);
            }
            on(eventName, callback, onError) {
                if (eventName !== 'value') throw new Error('Unsupported data event');
                let active = true;
                let loading = false;
                let paused = false;
                let previousValue;
                const refresh = async () => {
                    if (!active || paused || loading) return;
                    loading = true;
                    try {
                        const snapshot = await this.once('value');
                        const serialized = JSON.stringify(snapshot.val());
                        if (serialized !== previousValue) {
                            previousValue = serialized;
                            callback(snapshot);
                        }
                    } catch (error) {
                        if (error.status === 401) {
                            paused = true;
                            return;
                        }
                        if (onError) onError(error);
                        else console.error('Local data read failed:', error);
                    } finally {
                        loading = false;
                    }
                };
                const resume = () => {
                    if (!active || !paused) return;
                    paused = false;
                    refresh();
                };
                window.localDataSubscriptions.add(resume);
                refresh();
                const timer = window.setInterval(refresh, 2000);
                return () => {
                    active = false;
                    window.localDataSubscriptions.delete(resume);
                    window.clearInterval(timer);
                };
            }
            set(value) {
                return localDataRequest(this.database, this.path, 'PUT', value);
            }
            remove() {
                return localDataRequest(this.database, this.path, 'DELETE');
            }
            push(value) {
                const bytes = new Uint8Array(12);
                crypto.getRandomValues(bytes);
                const key = `-${Date.now().toString(36)}${[...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('')}`;
                const child = this.child(key);
                if (arguments.length) child.set(value);
                return child;
            }
        }

        window.firebase = {
            initializeApp(config, name = '[DEFAULT]') { return { config, name }; },
            database(app) {
                const database = app && app.name === 'blog' ? 'blog' : 'portal';
                return { ref(path = '') { return new LocalReference(database, String(path)); } };
            }
        };
        window.localDataSubscriptions = new Set();
        window.resumeLocalDataSubscriptions = () => {
            window.localDataSubscriptions.forEach(resume => resume());
        };
    </script>"""

FIREBASE_CONFIGURATION = """        // --- FIREBASE CONFIGURATION ---
        const firebaseConfig = {
            databaseURL: "https://flairdiva-7399b-default-rtdb.europe-west1.firebasedatabase.app"
        };
        firebase.initializeApp(firebaseConfig);
        const database = firebase.database();
        const blogDatabase = firebase.database(firebase.initializeApp({
            databaseURL: "https://flairdiva-blog-default-rtdb.firebaseio.com"
        }, 'blog'));"""


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _data_blob(data: bytes) -> tuple[DataBlob, Any]:
    buffer = ctypes.create_string_buffer(data)
    blob = DataBlob(
        len(data),
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)),
    )
    return blob, buffer


def _is_windows() -> bool:
    return os.name == "nt"


def _dpapi_functions() -> tuple[Any, Any]:
    if not _is_windows():
        raise RuntimeError("Recoverable account PINs require Windows DPAPI.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def protect_password(password: str) -> str:
    crypt32, kernel32 = _dpapi_functions()
    source, source_buffer = _data_blob(password.encode("utf-8"))
    entropy, entropy_buffer = _data_blob(b"FlairsHub-account-pin-v1")
    buffers = [source_buffer, entropy_buffer]
    protected = DataBlob()
    if not crypt32.CryptProtectData(
        ctypes.byref(source),
        "Flairs Hub account PIN",
        ctypes.byref(entropy),
        None,
        None,
        1,
        ctypes.byref(protected),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        encrypted = ctypes.string_at(protected.pbData, protected.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(protected.pbData, ctypes.c_void_p))
        buffers.clear()
    return base64.urlsafe_b64encode(encrypted).decode("ascii")


def reveal_password(encrypted_password: str) -> str:
    try:
        encrypted = base64.b64decode(
            encrypted_password.encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
    except (UnicodeError, ValueError) as error:
        raise ValueError("Stored account credential is invalid.") from error
    crypt32, kernel32 = _dpapi_functions()
    source, source_buffer = _data_blob(encrypted)
    entropy, entropy_buffer = _data_blob(b"FlairsHub-account-pin-v1")
    buffers = [source_buffer, entropy_buffer]
    plain = DataBlob()
    description = wintypes.LPWSTR()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(source),
        ctypes.byref(description),
        ctypes.byref(entropy),
        None,
        None,
        1,
        ctypes.byref(plain),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        password = ctypes.string_at(plain.pbData, plain.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(ctypes.cast(plain.pbData, ctypes.c_void_p))
        if description:
            kernel32.LocalFree(ctypes.cast(description, ctypes.c_void_p))
        buffers.clear()
    return password


def replace_once(source: str, old: str, new: str, label: str) -> str:
    if source.count(old) != 1:
        raise RuntimeError(f"Unable to apply local-server page change: {label}.")
    return source.replace(old, new, 1)


def replace_pattern_once(source: str, pattern: str, replacement: str, label: str) -> str:
    result, count = re.subn(pattern, lambda _: replacement, source, count=1, flags=re.DOTALL)
    if count != 1:
        raise RuntimeError(f"Unable to apply local-server page change: {label}.")
    return result


def render_index(source: str) -> str:
    source = replace_once(source, FIREBASE_SCRIPT_TAGS, LOCAL_DATABASE_ADAPTER, "database adapter")
    source = replace_once(source, FIREBASE_CONFIGURATION, """        firebase.initializeApp({});
        const database = firebase.database();
        const blogDatabase = firebase.database(firebase.initializeApp({}, 'blog'));""", "database configuration")
    source = replace_pattern_once(
        source,
        r"        // --- AUTO-LOGIN INITIALIZATION ---\n        window\.addEventListener\('DOMContentLoaded', \(\) => \{.*?\n        \}\);\n\n        // --- AUTHENTICATION ---",
        """        // --- SERVER SESSION INITIALIZATION ---
        window.addEventListener('DOMContentLoaded', async () => {
            const urlParams = new URLSearchParams(window.location.search);
            const loginUser = urlParams.get('user') || urlParams.get('flair');
            const loginPin = urlParams.get('pin');
            if (loginUser && loginPin) {
                urlParams.delete('user');
                urlParams.delete('flair');
                urlParams.delete('pin');
                const remainingParams = urlParams.toString();
                const cleanUrl = `${window.location.pathname}${remainingParams ? `?${remainingParams}` : ''}${window.location.hash}`;
                window.history.replaceState(null, '', cleanUrl);
                clearStoredCredentials();
                document.getElementById('username').value = loginUser;
                document.getElementById('pin').value = loginPin;
                await handleLogin('auto-link');
                return;
            }
            if (urlParams.has('user') || urlParams.has('flair') || urlParams.has('pin')) {
                urlParams.delete('user');
                urlParams.delete('flair');
                urlParams.delete('pin');
                const remainingParams = urlParams.toString();
                const cleanUrl = `${window.location.pathname}${remainingParams ? `?${remainingParams}` : ''}${window.location.hash}`;
                window.history.replaceState(null, '', cleanUrl);
            }
            clearStoredCredentials();

            const euiParam = [...urlParams.entries()].find(([key]) => key.toLowerCase() === 'eui');
            if (euiParam && euiParam[1]) {
                activateEuiViewMode(euiParam[1]);
                return;
            }
            if (urlParams.has('profile')) {
                activateProfileEmbedMode(urlParams.get('profile'), urlParams.get('allowselection'));
                return;
            }

            const wasRedirected = sessionStorage.getItem('flairs_login_redirect_notice') === 'true';
            if (wasRedirected) {
                sessionStorage.removeItem('flairs_login_redirect_notice');
                showLoginToast("You aren't signed into your account yet. You cannot access that link until you log in.", 'negative');
            }
            try {
                const response = await fetch('/api/session', { credentials: 'same-origin' });
                if (!response.ok) return;
                const session = await response.json();
                if (!session.authenticated) return;
                currentUser = session.username;
                calUsersDataMap[currentUser] = session.user;
                window.resumeLocalDataSubscriptions();
                if (!calInitialized) initCalendarModule();
                applyUserModerationState(currentUser, session.user, 'session');
            } catch (error) {
                console.error('Unable to restore the server session:', error);
            }
        });

        // --- AUTHENTICATION ---""",
        "server-side login and session restore",
    )
    source = replace_pattern_once(
        source,
        r"        async function handleLogin\(.*?\n        \}\n\n        function resetTabsToPortal",
        """        async function handleLogin(loginSource = 'manual') {
            if (isProfileMode) return;
            const usernameInput = document.getElementById('username').value.trim().toLowerCase();
            const pinInput = document.getElementById('pin').value.trim();
            if (!usernameInput || !pinInput) {
                showAuthError("Please enter both username and PIN");
                return;
            }
            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username: usernameInput, password: pinInput })
                });
                const result = await response.json();
                document.getElementById('pin').value = '';
                if (!response.ok) {
                    showAuthError(result.error || "Invalid username or PIN");
                    clearStoredCredentials();
                    return;
                }
                currentUser = result.username;
                calUsersDataMap[currentUser] = result.user;
                window.resumeLocalDataSubscriptions();
                if (!calInitialized) initCalendarModule();
                applyUserModerationState(currentUser, result.user, loginSource);
            } catch (error) {
                document.getElementById('pin').value = '';
                console.error("Server authentication error:", error);
                showAuthError("Authentication error. Check the local server connection.");
            }
        }

        function resetTabsToPortal""",
        "credential verification",
    )
    source = replace_pattern_once(
        source,
        r"        function handleLogout\(\) \{.*?\n        \}\n\n        function clearStoredCredentials\(\)",
        """        function handleLogout() {
            if (isProfileMode) return;
            showLoginToast(`Successfully logged out of account: <b>${currentUser}</b>`);
            fetch('/api/logout', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: '{}'
            }).catch(error => console.error('Server logout failed:', error));
            clearStoredCredentials();
            isAuthenticated = false;
            isAdmin = false;
            userCanEdit = true;
            userLandingPage = "view";
            calIsEditMode = false;
            currentUser = "";
            currentUserNotice = null;
            currentUserWarning = null;
            currentUserBan = null;
            if (typeof acknowledgedModeration !== 'undefined') acknowledgedModeration.clear();
            hideBanScreen();
            hideWarningScreen();
            hideNoticeScreen();
            resetTabsToPortal();
            document.getElementById('username').value = '';
            document.getElementById('pin').value = '';
            authError.style.display = 'none';
            hubContainer.style.display = 'none';
            authOverlay.style.display = 'flex';
            adminTabBar.style.display = 'none';
            document.getElementById('managementTabBtn').style.display = 'none';
            editBlogButton.style.display = 'none';
            calModeSegmented.style.display = 'none';
            document.getElementById('blog-editor-top-actions').classList.remove('visible');
            document.getElementById('blog-editor-activity').classList.remove('visible');
            floatingBlogSave.classList.remove('visible');
            if (bgVideoLayer) {
                bgVideoLayer.pause();
                bgVideoLayer.style.display = 'none';
            }
        }

        function clearStoredCredentials()""",
        "logout and credential cleanup",
    )
    source = replace_once(source, "        let currentPin = \"\";\n", "", "PIN state removal")
    source = replace_once(
        source,
        "            localStorage.setItem('flairs_hub_user', currentUser);\n            localStorage.setItem('flairs_hub_pin', currentPin);\n",
        "            clearStoredCredentials();\n",
        "browser credential storage removal",
    )
    source = replace_once(
        source,
        "                const targetUrl = `${project.url}?user=${encodeURIComponent(currentUser)}&pin=${encodeURIComponent(currentPin)}`;\n",
        "",
        "credential-free project links",
    )
    source = replace_once(source, "                card.href = targetUrl;", "                card.href = project.url;", "credential-free project links")
    source = replace_once(
        source,
        "                                currentPin = newPin;\n                                localStorage.setItem('flairs_hub_pin', newPin);\n",
        "",
        "PIN change storage removal",
    )
    source = replace_once(
        source,
        "        function buildPortalLoginUrl(username, pin) {\n            return `https://flairdiva.github.io/MyProjects/?user=${encodeURIComponent(username)}&pin=${encodeURIComponent(pin)}`;\n        }",
        """        function buildPortalLoginUrl(username, pin) {
            const loginUrl = new URL(window.location.pathname, window.location.origin);
            if (pin) {
                loginUrl.searchParams.set('user', username);
                loginUrl.searchParams.set('pin', pin);
            }
            return loginUrl.toString();
        }""",
        "credential-free login links",
    )
    source = replace_once(
        source,
        '                        const safePin = String(userObj.pin ?? "");',
        """                        const pinValue = typeof userObj.pin === 'string' ? userObj.pin : '';
                        const safePin = htmlEscape(pinValue || "Unavailable");
                        const initialUrl = buildPortalLoginUrl(u, pinValue);""",
        "administrator account credentials",
    )
    source = replace_once(
        source,
        'aria-label="PIN hidden; hover or focus to reveal"',
        'aria-label="PIN; hover or focus to reveal"',
        "accurate credential reveal label",
    )
    source = source.replace(
        "            const warningInfo = normalizeWarningData(userData.warning);\n            const noticeInfo = normalizeNoticeData(userData.notice);",
        """            const warningInfo = acknowledgedModeration.has(`${username}:warning`)
                ? null
                : normalizeWarningData(userData.warning);
            const noticeInfo = acknowledgedModeration.has(`${username}:notice`)
                ? null
                : normalizeNoticeData(userData.notice);""",
        1,
    )
    source = source.replace(
        "        let currentUserBan = null;\n",
        "        let currentUserBan = null;\n        const acknowledgedModeration = new Set();\n",
        1,
    )
    source = replace_pattern_once(
        source,
        r"        function dismissUserWarning\(\) \{.*?\n        \}\n\n        function dismissUserNotice\(\) \{.*?\n        \}",
        """        function dismissUserWarning() {
            const checkbox = document.getElementById('warning-understood-checkbox');
            if (!checkbox || !checkbox.checked || !currentUser) return;
            acknowledgedModeration.add(`${currentUser}:warning`);
            currentUserWarning = null;
            applyUserModerationState(currentUser, calUsersDataMap[currentUser], 'manual');
            showLoginToast('Warning acknowledged for this session; an admin must clear it permanently.');
        }

        function dismissUserNotice() {
            if (!currentUser) return;
            acknowledgedModeration.add(`${currentUser}:notice`);
            currentUserNotice = null;
            applyUserModerationState(currentUser, calUsersDataMap[currentUser], 'manual');
            showLoginToast('Notice acknowledged for this session; an admin must clear it permanently.');
        }""",
        "non-writing moderation acknowledgement",
    )
    source = replace_once(
        source,
        "        const blogDatabase = firebase.database(firebase.initializeApp({}, 'blog'));",
        """        const blogDatabase = firebase.database(firebase.initializeApp({}, 'blog'));
        function htmlEscape(value) {
            return String(value).replace(/[&<>"']/g, character => ({
                '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
            })[character]);
        }""",
        "safe account display",
    )
    source = replace_once(
        source,
        "            if (isAdmin) listenUserManagementData();\n",
        "",
        "load recovered credentials only in management",
    )
    source = replace_once(
        source,
        "            if (!currentTab || currentTab === nextTab) return;",
        """            if (!currentTab || currentTab === nextTab) return;

            if (tabName === 'management') listenUserManagementData();
            else stopUserManagementData();""",
        "limit recovered credentials to management tab",
    )
    table_start = source.index("        function listenUserManagementData()")
    table_end = source.index("\n        function updateUserLandingPage", table_start)
    table_code = source[table_start:table_end]
    table_code = table_code.replace(
        "                        const initialUrl = buildPortalLoginUrl(u, safePin);\n",
        "",
        1,
    )
    table_code = table_code.replace(
        "updateUserGeneratedLink('${u}', '${safePin}', this.value)",
        "updateUserGeneratedLink(${userArg}, ${pinArg}, this.value)",
        1,
    )
    table_code = table_code.replace(
        "        function listenUserManagementData() {",
        """        let stopManagementUserData = null;
        function listenUserManagementData() {
            if (stopManagementUserData) stopManagementUserData();""",
        1,
    )
    table_code = table_code.replace(
        "database.ref('users').on('value', (snapshot) => {",
        "stopManagementUserData = window.listenAdminUserData((snapshot) => {",
        1,
    )
    table_code = table_code.replace(
        "                    Object.keys(usersMap).forEach(u => {\n                        const userObj = usersMap[u];",
        """                    Object.keys(usersMap).forEach(u => {
                        const userObj = usersMap[u];
                        const safeUsername = htmlEscape(u);
                        const userArg = htmlEscape(JSON.stringify(u));""",
        1,
    )
    table_code = table_code.replace(
        '                        const safePin = htmlEscape(pinValue || "Unavailable");',
        """                        const safePin = htmlEscape(pinValue || "Unavailable");
                        const pinArg = htmlEscape(JSON.stringify(pinValue));""",
        1,
    )
    table_code = table_code.replace("<b>${u}</b>", "<b>${safeUsername}</b>")
    table_code = table_code.replace("'${u}'", "${userArg}")
    table_code = table_code.replace("id=\"goto-select-${u}\"", "id=\"goto-select-${safeUsername}\"")
    table_code = table_code.replace("id=\"link-${u}\"", "id=\"link-${safeUsername}\"")
    table_code = table_code.replace("id=\"mod-menu-${u}\"", "id=\"mod-menu-${safeUsername}\"")
    table_code = table_code.replace(
        "noticeInfo.message.replace(/\"/g, '&quot;')",
        "htmlEscape(noticeInfo.message)",
    )
    table_code = table_code.replace(
        "warnInfo.message.replace(/\"/g, '&quot;')",
        "htmlEscape(warnInfo.message)",
    )
    table_code = table_code.replace(
        "banInfo.reason.replace(/\"/g, '&quot;')",
        "htmlEscape(banInfo.reason)",
    )
    table_code = table_code.replace("${initialUrl}", "${htmlEscape(initialUrl)}")
    table_code += """

        function stopUserManagementData() {
            if (stopManagementUserData) {
                stopManagementUserData();
                stopManagementUserData = null;
            }
            const tableBody = document.getElementById("userTableBody");
            if (tableBody) tableBody.replaceChildren();
        }
"""
    source = source[:table_start] + table_code + source[table_end:]
    source = replace_once(
        source,
        "we personally despice passwords; each authorized individual to use this page has been dm'ed a special login link which after one use will automatically log you into this portal, any and all other services will from then on automatically use the account that's logged in on this page",
        "Sign in with your account PIN or a private administrator login link. Login-link credentials are removed from the address bar after verification.",
        "secure login instructions",
    )
    source = replace_once(
        source,
        "Select a project below to launch with your credentials auto-applied.",
        "Select a project below to open it. Sign in separately where required.",
        "credential-free project instructions",
    )
    source = replace_once(
        source,
        "Export a JSON backup of the portal and blog databases. Backups include account PINs, so store them securely. Importing a backup replaces all current data in both databases.",
        "Export a JSON backup of the portal and blog data. Credentials are excluded; imported PINs are hashed and protected for administrator-only recovery. Importing replaces portal and blog content.",
        "credential-free backup instructions",
    )
    source = replace_pattern_once(
        source,
        r"        function createNewUser\(\) \{.*?\n        \}",
        """        async function createNewUser() {
            const newName = document.getElementById("newUsername").value.trim().toLowerCase();
            const newPin = document.getElementById("newPin").value.trim();
            const newCanEdit = document.getElementById("newCanEdit").checked;
            const newIsAdmin = document.getElementById("newIsAdmin").checked;
            const newLanding = document.getElementById("newLandingPage").value;
            const status = document.getElementById("addUserStatus");
            if (!/^[a-z0-9_.-]{1,48}$/.test(newName) || newName === "." || newName === ".." || newPin.length !== 4) {
                status.innerText = "Use a lowercase username (letters, digits, dot, underscore or hyphen; max 48) and a 4-digit PIN.";
                return;
            }
            try {
                await database.ref(`users/${newName}`).set({
                    pin: String(newPin),
                    canEdit: newCanEdit,
                    admin: newIsAdmin,
                    landingPage: newLanding
                });
                status.innerText = `User '${newName}' created successfully!`;
                document.getElementById("newUsername").value = "";
                document.getElementById("newPin").value = "";
                document.getElementById("newCanEdit").checked = true;
                document.getElementById("newIsAdmin").checked = false;
                document.getElementById("newLandingPage").value = "view";
                updateNewUserLandingOptions();
            } catch (error) {
                console.error("User creation failed:", error);
                status.innerText = error.message || "Unable to create user.";
            }
        }""",
        "validated account creation",
    )
    if "currentPin" in source or "localStorage.setItem('flairs_hub_pin'" in source:
        raise RuntimeError("The served page still contains browser-stored credentials.")
    if "databaseURL" in source or "gstatic.com/firebasejs" in source:
        raise RuntimeError("The served page still refers to a remote Firebase database.")
    return source


def truthy(value: Any) -> bool:
    return value is True or value == "true"


def valid_username(username: Any) -> bool:
    return isinstance(username, str) and username not in {".", ".."} and bool(
        USERNAME_RE.fullmatch(username)
    )


def password_record(password: str) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return {
        "_password_salt": salt.hex(),
        "_password_hash": digest.hex(),
    }


def verify_password(user: dict[str, Any], password: str) -> bool:
    salt_hex = user.get("_password_salt")
    digest_hex = user.get("_password_hash")
    if not isinstance(salt_hex, str) or not isinstance(digest_hex, str):
        return False
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return hmac.compare_digest(actual, expected)


def account_record(incoming: Any, previous: Any = None) -> dict[str, Any]:
    if not isinstance(incoming, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Account data must be an object.")
    old = previous if isinstance(previous, dict) else {}
    account = {
        key: copy.deepcopy(value)
        for key, value in incoming.items()
        if key not in PRIVATE_USER_FIELDS
    }
    if "pin" in incoming:
        password = str(incoming["pin"])
        if not password or len(password) > 256:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid account credential.")
        account.update(password_record(password))
        account["_password_encrypted"] = protect_password(password)
    else:
        for key in ("_password_hash", "_password_salt", "_password_encrypted"):
            if isinstance(old.get(key), str):
                account[key] = old[key]
    return account


def clean_user(user: Any, username: str, viewer: str | None, is_admin: bool) -> Any:
    if not isinstance(user, dict):
        return None
    clean = {
        key: copy.deepcopy(value)
        for key, value in user.items()
        if key not in PRIVATE_USER_FIELDS
    }
    if not is_admin and username != viewer:
        return {
            key: clean[key]
            for key in ("admin", "canEdit", "landingPage")
            if key in clean
        }
    if not is_admin:
        clean["canEdit"] = False
    return clean


def validate_path(path: str, allow_pin: bool = False) -> list[str]:
    if not isinstance(path, str) or len(path) > 1024:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid data path.")
    path = path.strip("/")
    if not path:
        return []
    parts = path.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid data path.")
    private_fields = PRIVATE_USER_FIELDS - ({"pin"} if allow_pin else set())
    if any(part in private_fields for part in parts):
        raise ApiError(HTTPStatus.FORBIDDEN, "Credential fields are not accessible.")
    return parts


def get_at_path(root: Any, parts: list[str]) -> Any:
    value = root
    for part in parts:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def set_at_path(root: dict[str, Any], parts: list[str], value: Any) -> None:
    if not parts:
        if not isinstance(value, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Database root must be an object.")
        root.clear()
        root.update(copy.deepcopy(value))
        return
    node = root
    for part in parts[:-1]:
        existing = node.get(part)
        if not isinstance(existing, dict):
            existing = {}
            node[part] = existing
        node = existing
    if value is None:
        node.pop(parts[-1], None)
    else:
        node[parts[-1]] = copy.deepcopy(value)


def remove_at_path(root: dict[str, Any], parts: list[str]) -> None:
    if not parts:
        root.clear()
        return
    node: Any = root
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return
        node = node[part]
    if isinstance(node, dict):
        node.pop(parts[-1], None)


def normalize_users(root: dict[str, Any], previous: dict[str, Any]) -> None:
    users = root.get("users")
    if users is None:
        root["users"] = {}
        return
    if not isinstance(users, dict):
        raise RuntimeError("The users section of datastore.json must be an object.")
    old_users = previous.get("users", {})
    if not isinstance(old_users, dict):
        old_users = {}
    if any(not valid_username(username) for username in users):
        raise RuntimeError("Account names in datastore.json must be lowercase letters, digits, dots, underscores or hyphens.")
    root["users"] = {
        username: account_record(user, old_users.get(username))
        for username, user in users.items()
    }


def has_admin(root: dict[str, Any]) -> bool:
    users = root.get("users")
    return isinstance(users, dict) and any(
        isinstance(user, dict)
        and truthy(user.get("admin"))
        and isinstance(user.get("_password_hash"), str)
        and isinstance(user.get("_password_salt"), str)
        for user in users.values()
    )


def save_store(store: dict[str, Any]) -> None:
    DATASTORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix="datastore-", suffix=".tmp", dir=str(DATASTORE_PATH.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            json.dump(store, output, ensure_ascii=False, indent=2, allow_nan=False)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        try:
            os.chmod(temporary_name, 0o600)
        except OSError:
            pass
        os.replace(temporary_name, DATASTORE_PATH)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def bootstrap_admin(store: dict[str, Any]) -> tuple[str, str]:
    users = store["portal"].setdefault("users", {})
    username = os.environ.get("FLAIRS_ADMIN_USERNAME", "admin").strip().lower()
    password = os.environ.get("FLAIRS_ADMIN_PASSWORD")
    if not valid_username(username):
        raise RuntimeError("FLAIRS_ADMIN_USERNAME must be 1-48 simple account characters.")
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(24)
    if len(password) < 12:
        raise RuntimeError("FLAIRS_ADMIN_PASSWORD must contain at least 12 characters.")
    users[username] = {
        "admin": True,
        "canEdit": True,
        "landingPage": "view",
        **password_record(password),
    }
    return username, password if generated else ""


def load_store() -> None:
    global STORE
    created = not DATASTORE_PATH.exists() or DATASTORE_PATH.stat().st_size == 0
    if created:
        store: dict[str, Any] = {"portal": {}, "blog": {}}
        loaded: dict[str, Any] = {}
    else:
        try:
            with DATASTORE_PATH.open("r", encoding="utf-8") as source:
                loaded = json.load(source)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Unable to read {DATASTORE_PATH}: {error}") from error
        if not isinstance(loaded, dict):
            raise RuntimeError("datastore.json must contain a JSON object.")
        if loaded.get("format") == "flairs-hub-backup":
            databases = loaded.get("databases")
            if not isinstance(databases, dict):
                raise RuntimeError("The backup in datastore.json is invalid.")
            store = {
                "portal": databases.get("portal") or {},
                "blog": databases.get("blog") or {},
            }
        else:
            store = {
                "portal": loaded.get("portal") or {},
                "blog": loaded.get("blog") or {},
            }
    if not isinstance(store["portal"], dict) or not isinstance(store["blog"], dict):
        raise RuntimeError("Portal and blog data must be JSON objects.")
    original_portal = copy.deepcopy(store["portal"])
    normalize_users(store["portal"], original_portal)

    if not has_admin(store["portal"]):
        username, generated_password = bootstrap_admin(store)
        save_store(store)
        STORE = store
        if generated_password:
            print(
                "\nFirst-run administrator account\n"
                f"  Username: {username}\n"
                f"  Password: {generated_password}\n"
                "Save this password now; it will not be shown again.\n"
            )
        else:
            print(f"Created administrator account '{username}' from environment settings.")
        return

    # Persist migration of imported plaintext PINs into protected credential records.
    if store != loaded:
        save_store(store)
    STORE = store


def session_user(handler: BaseHTTPRequestHandler) -> tuple[str, dict[str, Any]] | None:
    cookie = SimpleCookie()
    try:
        cookie.load(handler.headers.get("Cookie", ""))
    except Exception:
        return None
    morsel = cookie.get(SESSION_COOKIE)
    if morsel is None:
        return None
    token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
    now = time.time()
    with SESSION_LOCK:
        session = SESSIONS.get(token_hash)
        if session is None:
            return None
        username, expires = session
        if expires <= now:
            SESSIONS.pop(token_hash, None)
            return None
    with DATA_LOCK:
        user = STORE["portal"].get("users", {}).get(username)
        if not isinstance(user, dict):
            with SESSION_LOCK:
                SESSIONS.pop(token_hash, None)
            return None
        return username, copy.deepcopy(user)


def make_session(handler: BaseHTTPRequestHandler, username: str) -> None:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with SESSION_LOCK:
        SESSIONS[token_hash] = (username, time.time() + SESSION_SECONDS)
    handler.send_header(
        "Set-Cookie",
        f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}",
    )


def clear_session(handler: BaseHTTPRequestHandler) -> str:
    cookie = SimpleCookie()
    try:
        cookie.load(handler.headers.get("Cookie", ""))
    except Exception:
        cookie = SimpleCookie()
    morsel = cookie.get(SESSION_COOKIE)
    if morsel is not None:
        token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
        with SESSION_LOCK:
            SESSIONS.pop(token_hash, None)
    return f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"


class HubHandler(BaseHTTPRequestHandler):
    server_version = "FlairsHub"
    sys_version = ""

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        path = urlsplit(self.path).path
        first_argument = args[0] if args else None
        if isinstance(first_argument, str) and first_argument.split(" ", 1)[0] in {
            "GET", "HEAD", "POST", "PUT", "DELETE"
        }:
            logging.info("%s %s", self.client_address[0], path)
        else:
            logging.info("%s %s | %s %s", self.client_address[0], path, format, args)

    def send_json(
        self,
        status: HTTPStatus,
        value: Any,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid request length.") from error
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request is too large.")
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Request body must be valid JSON.") from error

    def require_same_origin(self) -> None:
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        parsed = urlsplit(origin or "")
        if not origin or parsed.scheme not in {"http", "https"} or parsed.netloc.lower() != host.lower():
            raise ApiError(HTTPStatus.FORBIDDEN, "Cross-origin requests are not allowed.")

    def require_admin(self) -> tuple[str, dict[str, Any]]:
        current = session_user(self)
        if current is None:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Please log in.")
        username, user = current
        if not truthy(user.get("admin")):
            raise ApiError(HTTPStatus.FORBIDDEN, "Administrator access is required.")
        return username, user

    def do_GET(self) -> None:
        route = urlsplit(self.path)
        if route.path == "/api/session":
            current = session_user(self)
            if current is None:
                self.send_json(HTTPStatus.OK, {"authenticated": False})
                return
            username, user = current
            self.send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "username": username,
                    "user": clean_user(user, username, username, truthy(user.get("admin"))),
                },
            )
            return
        if route.path == "/api/admin/management-users":
            try:
                self.handle_management_users()
            except ApiError as error:
                self.send_json(error.status, {"error": error.message})
            except Exception:
                logging.exception("Administrator account data read failed")
                self.send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "Unable to read administrator account data."},
                )
            return
        if route.path == "/api/data":
            try:
                self.handle_data_read(parse_qs(route.query))
            except ApiError as error:
                self.send_json(error.status, {"error": error.message})
            except Exception:
                logging.exception("Data read failed")
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to read data."})
            return
        if route.path in {"/", "/index.html"}:
            self.serve_index()
            return
        self.serve_static(route.path)

    def do_POST(self) -> None:
        route = urlsplit(self.path)
        try:
            if route.path == "/api/login":
                self.require_same_origin()
                self.handle_login()
            elif route.path == "/api/logout":
                self.require_same_origin()
                cookie = clear_session(self)
                self.send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    extra_headers=[("Set-Cookie", cookie)],
                )
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except ApiError as error:
            self.send_json(error.status, {"error": error.message})
        except Exception:
            logging.exception("Request failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Request failed."})

    def do_PUT(self) -> None:
        try:
            self.require_same_origin()
            self.require_admin()
            payload = self.read_json()
            if not isinstance(payload, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid write request.")
            database = payload.get("database")
            parts = validate_path(payload.get("path", ""), allow_pin=True)
            if database not in {"portal", "blog"}:
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
            self.mutate(database, parts, payload.get("value"), remove=False)
            self.send_json(HTTPStatus.OK, {"ok": True})
        except ApiError as error:
            self.send_json(error.status, {"error": error.message})
        except Exception:
            logging.exception("Data write failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to save data."})

    def do_DELETE(self) -> None:
        try:
            self.require_same_origin()
            self.require_admin()
            payload = self.read_json()
            if not isinstance(payload, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid delete request.")
            database = payload.get("database")
            parts = validate_path(payload.get("path", ""), allow_pin=True)
            if database not in {"portal", "blog"}:
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
            self.mutate(database, parts, None, remove=True)
            self.send_json(HTTPStatus.OK, {"ok": True})
        except ApiError as error:
            self.send_json(error.status, {"error": error.message})
        except Exception:
            logging.exception("Data deletion failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Unable to delete data."})

    def handle_login(self) -> None:
        payload = self.read_json()
        if not isinstance(payload, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid login request.")
        username = str(payload.get("username", "")).strip().lower()
        password = str(payload.get("password", "")).strip()
        if not valid_username(username) or not password or len(password) > 256:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Invalid username or PIN.")

        key = (self.client_address[0], username)
        now = time.time()
        with SESSION_LOCK:
            attempts = [item for item in LOGIN_ATTEMPTS.get(key, []) if now - item < 900]
            if len(attempts) >= 5:
                LOGIN_ATTEMPTS[key] = attempts
                raise ApiError(HTTPStatus.TOO_MANY_REQUESTS, "Too many login attempts. Try again in 15 minutes.")
            LOGIN_ATTEMPTS[key] = attempts

        with DATA_LOCK:
            user = STORE["portal"].get("users", {}).get(username)
            valid = (
                isinstance(user, dict)
                and verify_password(user, password)
                and (truthy(user.get("admin")) or user.get("canEdit") in (None, True, "true"))
            )
            if valid:
                user = copy.deepcopy(user)
        if not valid:
            with SESSION_LOCK:
                LOGIN_ATTEMPTS.setdefault(key, []).append(now)
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Invalid username or PIN.")

        with SESSION_LOCK:
            LOGIN_ATTEMPTS.pop(key, None)
        is_admin = truthy(user.get("admin"))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        make_session(self, username)
        self.end_headers()
        response = {
            "username": username,
            "user": clean_user(user, username, username, is_admin),
        }
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode("utf-8"))

    def handle_data_read(self, query: dict[str, list[str]]) -> None:
        database = query.get("database", ["portal"])[0]
        if database not in {"portal", "blog"}:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid database.")
        parts = validate_path(query.get("path", [""])[0])
        current = session_user(self)
        username = current[0] if current else None
        user = current[1] if current else {}
        is_admin = truthy(user.get("admin"))
        root_name = parts[0] if parts else ""

        if current is None:
            if database != "portal" or root_name not in {"events", "communityEvents", "users"}:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please log in."})
                return
        elif not is_admin:
            if not parts:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
                return
            if database == "blog" and root_name != "blog":
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
                return
            if database == "portal" and root_name not in {"events", "communityEvents", "users"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
                return
            if database == "portal" and root_name == "users" and len(parts) >= 2:
                if parts[1] != username and not (
                    len(parts) == 3 and parts[2] in {"admin", "canEdit", "landingPage"}
                ):
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
                    return

        with DATA_LOCK:
            value = copy.deepcopy(get_at_path(STORE[database], parts))
        if database == "portal" and not parts and isinstance(value, dict):
            users = value.get("users")
            if isinstance(users, dict):
                value["users"] = {
                    name: clean_user(item, name, username, is_admin)
                    for name, item in users.items()
                }
        elif database == "portal" and root_name == "users":
            if len(parts) == 1 and isinstance(value, dict):
                value = {
                    name: clean_user(item, name, username, is_admin)
                    for name, item in value.items()
                }
            elif len(parts) >= 2:
                value = clean_user(value, parts[1], username, is_admin)
                if len(parts) > 2:
                    value = get_at_path(value, parts[2:]) if isinstance(value, dict) else None
        self.send_json(HTTPStatus.OK, {"value": value, "exists": value is not None})

    def handle_management_users(self) -> None:
        self.require_admin()
        with DATA_LOCK:
            users = copy.deepcopy(STORE["portal"].get("users", {}))
        if not isinstance(users, dict):
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "Account data is invalid.")

        visible_users: dict[str, Any] = {}
        for username, user in users.items():
            if not isinstance(user, dict):
                continue
            visible = clean_user(user, username, username, True)
            if not isinstance(visible, dict):
                continue
            encrypted_password = user.get("_password_encrypted")
            if isinstance(encrypted_password, str):
                try:
                    visible["pin"] = reveal_password(encrypted_password)
                except (OSError, RuntimeError, ValueError) as error:
                    raise ApiError(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        "A stored account credential could not be recovered.",
                    ) from error
            visible_users[username] = visible
        self.send_json(
            HTTPStatus.OK,
            {"value": visible_users, "exists": True},
        )

    def mutate(
        self, database: str, parts: list[str], value: Any, remove: bool
    ) -> None:
        global STORE
        with DATA_LOCK:
            updated = copy.deepcopy(STORE)
            root = updated[database]
            previous = STORE[database]

            if database == "portal" and parts and parts[0] == "users":
                self.mutate_users(root, previous, parts, value, remove)
            elif database == "portal" and not parts and not remove:
                set_at_path(root, parts, value)
                normalize_users(root, previous)
            elif remove:
                remove_at_path(root, parts)
            else:
                set_at_path(root, parts, value)

            if not has_admin(updated["portal"]):
                raise ApiError(
                    HTTPStatus.CONFLICT,
                    "At least one administrator account with valid credentials must remain.",
                )
            save_store(updated)
            STORE = updated

    def mutate_users(
        self,
        root: dict[str, Any],
        previous: dict[str, Any],
        parts: list[str],
        value: Any,
        remove: bool,
    ) -> None:
        old_users = previous.get("users", {})
        if not isinstance(old_users, dict):
            old_users = {}
        users = root.setdefault("users", {})
        if not isinstance(users, dict):
            users = {}
            root["users"] = users

        if len(parts) == 1:
            if remove:
                root["users"] = {}
                return
            if not isinstance(value, dict):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Users data must be an object.")
            if any(not valid_username(name) for name in value):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid username in users data.")
            root["users"] = {
                name: account_record(item, old_users.get(name))
                for name, item in value.items()
            }
            return

        username = parts[1]
        if not valid_username(username):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid username.")
        if len(parts) == 2:
            if remove:
                users.pop(username, None)
            else:
                users[username] = account_record(value, old_users.get(username))
            return

        field = parts[2]
        if field in PRIVATE_USER_FIELDS:
            if field != "pin" or len(parts) != 3:
                raise ApiError(HTTPStatus.FORBIDDEN, "Credential fields cannot be accessed.")
            account = users.get(username)
            if not isinstance(account, dict):
                raise ApiError(HTTPStatus.NOT_FOUND, "Account does not exist.")
            account.pop("_password_hash", None)
            account.pop("_password_salt", None)
            account.pop("_password_encrypted", None)
            if not remove and value is not None:
                password = str(value)
                if not password or len(password) > 256:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid account credential.")
                account.update(password_record(password))
                account["_password_encrypted"] = protect_password(password)
            return

        account = users.get(username)
        if not isinstance(account, dict):
            raise ApiError(HTTPStatus.NOT_FOUND, "Account does not exist.")
        tail = parts[2:]
        if remove:
            remove_at_path(account, tail)
        else:
            set_at_path(account, tail, value)

    def serve_index(self) -> None:
        try:
            source = (BASE_DIR / "index.html").read_text(encoding="utf-8")
            body = render_index(source).encode("utf-8")
        except (OSError, RuntimeError) as error:
            logging.exception("Unable to prepare the local hub page")
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(error))
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def serve_static(self, route_path: str) -> None:
        relative = unquote(route_path).lstrip("/")
        if not relative or "\\" in relative:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        candidate = (BASE_DIR / relative).resolve()
        try:
            candidate.relative_to(BASE_DIR)
        except ValueError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if candidate.name in {"datastore.json", "servervariant.py"}:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not candidate.is_file() or candidate.suffix.lower() not in ALLOWED_STATIC_SUFFIXES:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.serve_file(candidate)

    def serve_file(self, path: Path, content_type: str | None = None) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if len(body) > 50 * 1024 * 1024:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        if content_type is None:
            import mimetypes

            content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    load_store()
    server = ThreadingHTTPServer((HOST, PORT), HubHandler)
    server.daemon_threads = True
    logging.info("Flairs Hub listening at http://%s:%s", HOST, PORT)
    print(f"Flairs Hub is running at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Flairs Hub.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()