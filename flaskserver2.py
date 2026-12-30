"""Local CypherVault API. Sessions and unlocked keys live only in this process."""
import hashlib
from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

COOKIE = "cv_session"
SESSION_SECONDS = 1800
WINDOW = 60
LIMIT = 5


def derive(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          dklen=32, maxmem=128 * 1024 * 1024)


def seal(key, plaintext, aad):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key, ciphertext, aad):
    return AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], aad)


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    path = Path(db_path or os.environ.get("CV_DB_PATH") or
                Path(__file__).resolve().parent / "instance" / "vault-v2.sqlite3").expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Create the database with restrictive permissions before SQLite opens it.
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)

    @contextmanager
    def connect():
        db = sqlite3.connect(path, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db
        finally:
            db.close()

    with connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
                salt BLOB NOT NULL, verifier BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS profiles (
                account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                profile BLOB NOT NULL, data BLOB NOT NULL,
                PRIMARY KEY (account_id, profile));
        """)
    sessions = {}
    attempts = {}
    lock = threading.Lock()

    def fail(message, status=400):
        return jsonify(error=message), status

    def fields(*names):
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None
        for name in names:
            value = data.get(name)
            if not isinstance(value, str) or not value.strip() or len(value) > 4096:
                return None
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                return None
        return data

    def limited():
        now = time.monotonic()
        ip = (request.remote_addr or "unknown", request.path == "/api/account/delete")
        with lock:
            for key in list(attempts):
                attempts[key] = [t for t in attempts[key] if now - t < WINDOW]
                if not attempts[key]:
                    del attempts[key]
            recent = attempts.setdefault(ip, [])
            if len(recent) >= LIMIT:
                return True
            recent.append(now)
        return False

    def session():
        token = request.cookies.get(COOKIE, "")
        now = time.monotonic()
        with lock:
            for t in list(sessions):
                if sessions[t][2] <= now:
                    del sessions[t]
            return sessions.get(token)

    def revoke():
        with lock:
            sessions.pop(request.cookies.get(COOKIE, ""), None)

    def clear_cookie(response):
        response.delete_cookie(COOKIE, httponly=True, samesite="Strict", path="/")
        return response

    def profile_index(key, profile):
        index_key = hmac.digest(key, b"CypherVault profile index v2", "sha256")
        return hmac.digest(index_key, profile.encode("utf-8"), "sha256")

    def aad(account_id, index):
        return b"CypherVault profile v2:" + str(account_id).encode("ascii") + b":" + index

    def expire(token):
        with lock:
            entry = sessions.get(token)
            if entry and entry[2] <= time.monotonic():
                sessions.pop(token, None)

    @app.before_request
    def same_origin():
        # API is for the local desktop process. Reject browser cross-origin requests.
        if request.path.startswith("/api/"):
            origin = request.headers.get("Origin")
            if origin and origin != request.host_url.rstrip("/"):
                return fail("Origin not allowed", 403)
            if request.method == "POST" and not request.is_json:
                return fail("JSON required", 415)

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return fail(exc.description, exc.code)

    @app.errorhandler(Exception)
    def internal_error(exc):
        app.logger.error("Request failed (%s)", type(exc).__name__)
        return fail("Internal server error", 500)

    @app.get("/api/health")
    def health():
        return jsonify(ok=True)

    @app.post("/api/register")
    def register():
        if limited():
            return fail("Too many requests", 429)
        data = fields("username", "password")
        if not data:
            return fail("Please fill out all fields")
        username, password = data["username"].strip(), data["password"]
        if len(username) > 128 or len(password) < 8:
            return fail("Username must be at most 128 characters and password at least 8")
        salt = secrets.token_bytes(16)
        key = derive(password, salt)
        verifier = seal(key, b"CypherVault account v1", b"account-verifier-v1")
        try:
            with connect() as db:
                db.execute("INSERT INTO accounts(username,salt,verifier) VALUES(?,?,?)",
                           (username, salt, verifier))
        except sqlite3.IntegrityError:
            return fail("Username already taken", 409)
        return jsonify(success=True), 201

    @app.post("/api/login")
    def login():
        if limited():
            return fail("Too many requests", 429)
        data = fields("username", "password")
        if not data:
            return fail("Please fill out all fields")
        with connect() as db:
            account = db.execute("SELECT * FROM accounts WHERE username=?",
                                 (data["username"].strip(),)).fetchone()
        key = derive(data["password"], account["salt"] if account else b"\0" * 16)
        valid = False
        if account:
            try:
                valid = hmac.compare_digest(unseal(key, account["verifier"],
                    b"account-verifier-v1"), b"CypherVault account v1")
            except Exception:
                pass
        if not valid:
            return fail("Invalid username or password", 401)
        revoke()
        token = secrets.token_urlsafe(32)
        with lock:
            sessions[token] = (account["id"], key, time.monotonic() + SESSION_SECONDS)
        timer = threading.Timer(SESSION_SECONDS + 0.1, expire, args=(token,))
        timer.daemon = True
        timer.start()
        response = jsonify(success=True)
        response.set_cookie(COOKIE, token, httponly=True, samesite="Strict",
                            max_age=max(1, int(SESSION_SECONDS)), path="/")
        return response

    @app.post("/api/logout")
    def logout():
        revoke()
        return clear_cookie(jsonify(success=True))

    @app.get("/api/profiles")
    def profiles():
        current = session()
        if not current:
            return fail("Login required", 401)
        account_id, key, _ = current
        with connect() as db:
            rows = db.execute("SELECT profile,data FROM profiles WHERE account_id=?",
                              (account_id,)).fetchall()
        result = []
        for row in rows:
            payload = json.loads(unseal(key, row["data"], aad(account_id, row["profile"])))
            result.append(payload)
        return jsonify(profiles=sorted(result, key=lambda item: item["profile"]))

    @app.post("/api/profile/store")
    def store():
        current = session()
        if not current:
            return fail("Login required", 401)
        data = fields("profile", "username", "password")
        if not data:
            return fail("Please fill out all fields")
        profile = data["profile"].strip()
        if len(profile) > 256:
            return fail("Profile name is too long")
        account_id, key, _ = current
        index = profile_index(key, profile)
        payload = json.dumps({"profile": profile, "username": data["username"], "password": data["password"]},
                             ensure_ascii=False).encode("utf-8")
        encrypted = seal(key, payload, aad(account_id, index))
        with connect() as db:
            db.execute("""INSERT INTO profiles(account_id,profile,data) VALUES(?,?,?)
                ON CONFLICT(account_id,profile) DO UPDATE SET data=excluded.data""",
                       (account_id, index, encrypted))
        return jsonify(success=True)

    @app.post("/api/profile/delete")
    def delete_profile():
        current = session()
        if not current:
            return fail("Login required", 401)
        data = fields("profile")
        if not data:
            return fail("Please fill out all fields")
        with connect() as db:
            cursor = db.execute("DELETE FROM profiles WHERE account_id=? AND profile=?",
                                (current[0], profile_index(current[1], data["profile"].strip())))
        if not cursor.rowcount:
            return fail("Profile not found", 404)
        return jsonify(success=True)

    @app.post("/api/account/delete")
    def delete_account():
        current = session()
        if not current:
            return fail("Login required", 401)
        if limited():
            return fail("Too many requests", 429)
        data = fields("password")
        if not data:
            return fail("Please fill out all fields")
        with connect() as db:
            row = db.execute("SELECT salt,verifier FROM accounts WHERE id=?", (current[0],)).fetchone()
            if not row:
                return fail("Login required", 401)
            key = derive(data["password"], row["salt"])
            if not hmac.compare_digest(key, current[1]):
                return fail("Invalid password", 401)
            db.execute("DELETE FROM accounts WHERE id=?", (current[0],))
        with lock:
            for token in list(sessions):
                if sessions[token][0] == current[0]:
                    del sessions[token]
        return clear_cookie(jsonify(success=True))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("CV_PORT", "5000")),
                     debug=False, use_reloader=False)
