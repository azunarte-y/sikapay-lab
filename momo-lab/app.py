"""
SikaPay Lab: a small mobile-money wallet API built to be tested.

It runs in two modes:
  LAB_MODE=vulnerable  ships five realistic flaws I see in African fintech APIs
  LAB_MODE=fixed       the same app with each flaw closed (used for retesting)

Everything here is fictional: people, numbers, wallets. It binds to 127.0.0.1 only.
Run:  LAB_MODE=vulnerable python3 app.py
"""
import os
import secrets
import sqlite3
import tempfile
import threading
import time

from flask import Flask, g, jsonify, request

MODE = os.environ.get("LAB_MODE", "vulnerable").lower()
assert MODE in ("vulnerable", "fixed"), "LAB_MODE must be vulnerable or fixed"
PORT = int(os.environ.get("LAB_PORT", "5055"))
DB_PATH = os.path.join(tempfile.mkdtemp(prefix="sikapay-"), "lab.db")

# Daily send limits per KYC tier, in GHS (modelled loosely on tiered mobile-money KYC).
KYC_LIMITS = {"minimum": 1_000, "medium": 10_000, "enhanced": 50_000}
OTP_MAX_ATTEMPTS = 5

app = Flask(__name__)
transfer_lock = threading.Lock()


# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        CREATE TABLE users (id INTEGER PRIMARY KEY, phone TEXT UNIQUE, pin TEXT,
                            display_name TEXT, ghana_card TEXT, kyc_tier TEXT);
        CREATE TABLE wallets (id TEXT PRIMARY KEY, user_id INTEGER, balance REAL);
        CREATE TABLE transfers (id INTEGER PRIMARY KEY, src TEXT, dst TEXT,
                                amount REAL, ts REAL);
        CREATE TABLE challenges (id TEXT PRIMARY KEY, user_id INTEGER, otp TEXT,
                                 attempts INTEGER DEFAULT 0, locked INTEGER DEFAULT 0);
        CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER);
        """
    )
    people = [
        # id, phone, pin, name, ghana card (fake), tier, wallet, balance
        (1, "0240000001", "4821", "Ama Tester", "GHA-000000001-1", "minimum", "W-1001", 100.0),
        (2, "0240000002", "1357", "Kofi Mensah", "GHA-000000002-2", "medium", "W-1002", 2500.0),
        (3, "0240000003", "9090", "Esi Boateng", "GHA-000000003-3", "enhanced", "W-1003", 18000.0),
    ]
    for uid, phone, pin, name, card, tier, wid, bal in people:
        conn.execute("INSERT INTO users VALUES (?,?,?,?,?,?)", (uid, phone, pin, name, card, tier))
        conn.execute("INSERT INTO wallets VALUES (?,?,?)", (wid, uid, bal))
    conn.commit()
    conn.close()


# ---------------------------------------------------------------- helpers
def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    row = db().execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (auth[7:],),
    ).fetchone()
    return row


def need_auth():
    user = current_user()
    if user is None:
        return None, (jsonify(error="unauthorised"), 401)
    return user, None


# ---------------------------------------------------------------- auth
@app.post("/api/v1/auth/login")
def login():
    body = request.get_json(force=True, silent=True) or {}
    user = db().execute(
        "SELECT * FROM users WHERE phone = ? AND pin = ?", (body.get("phone"), body.get("pin"))
    ).fetchone()
    if user is None:
        return jsonify(error="invalid phone or PIN"), 401
    challenge_id = secrets.token_hex(8)
    otp = f"{secrets.randbelow(10_000):04d}"
    db().execute("INSERT INTO challenges (id, user_id, otp) VALUES (?,?,?)",
                 (challenge_id, user["id"], otp))
    # Simulated SMS gateway: the OTP goes to the server log, never to the API response.
    app.logger.warning("SMS to %s: your SikaPay code is %s", user["phone"], otp)
    return jsonify(challenge_id=challenge_id, message="OTP sent by SMS")


@app.post("/api/v1/auth/otp")
def verify_otp():
    body = request.get_json(force=True, silent=True) or {}
    ch = db().execute("SELECT * FROM challenges WHERE id = ?", (body.get("challenge_id"),)).fetchone()
    if ch is None:
        return jsonify(error="unknown challenge"), 404

    if MODE == "fixed":
        if ch["locked"] or ch["attempts"] >= OTP_MAX_ATTEMPTS:
            db().execute("UPDATE challenges SET locked = 1 WHERE id = ?", (ch["id"],))
            return jsonify(error="too many attempts, start login again"), 429
        db().execute("UPDATE challenges SET attempts = attempts + 1 WHERE id = ?", (ch["id"],))
    # vulnerable: no attempt counter, no lockout, no expiry

    if not secrets.compare_digest(str(body.get("otp", "")), ch["otp"]):
        return jsonify(error="wrong code"), 401

    db().execute("DELETE FROM challenges WHERE id = ?", (ch["id"],))
    token = secrets.token_hex(24)
    db().execute("INSERT INTO sessions VALUES (?,?)", (token, ch["user_id"]))
    return jsonify(token=token)


# ---------------------------------------------------------------- profile
@app.get("/api/v1/users/me")
def me():
    user, err = need_auth()
    if err:
        return err
    return jsonify(id=user["id"], phone=user["phone"], display_name=user["display_name"],
                   kyc_tier=user["kyc_tier"], daily_limit=KYC_LIMITS[user["kyc_tier"]])


@app.patch("/api/v1/users/me")
def update_me():
    user, err = need_auth()
    if err:
        return err
    body = request.get_json(force=True, silent=True) or {}
    if MODE == "fixed":
        editable = {"display_name"}  # KYC tier only changes through the KYC review flow
    else:
        editable = {"display_name", "kyc_tier"}  # bound straight from the request body
    changes = {k: v for k, v in body.items() if k in editable}
    if "kyc_tier" in changes and changes["kyc_tier"] not in KYC_LIMITS:
        return jsonify(error="bad tier"), 400
    for col, val in changes.items():
        db().execute(f"UPDATE users SET {col} = ? WHERE id = ?", (val, user["id"]))
    return me()


# ---------------------------------------------------------------- wallets
@app.get("/api/v1/wallets/<wallet_id>")
def get_wallet(wallet_id):
    user, err = need_auth()
    if err:
        return err
    w = db().execute(
        "SELECT w.*, u.display_name, u.phone, u.ghana_card FROM wallets w "
        "JOIN users u ON u.id = w.user_id WHERE w.id = ?", (wallet_id,)
    ).fetchone()
    if w is None:
        return jsonify(error="not found"), 404
    if MODE == "fixed" and w["user_id"] != user["id"]:
        return jsonify(error="not found"), 404  # same answer as a missing wallet: no enumeration
    history = [dict(r) for r in db().execute(
        "SELECT src, dst, amount FROM transfers WHERE src = ? OR dst = ? ORDER BY id DESC LIMIT 5",
        (wallet_id, wallet_id))]
    return jsonify(wallet_id=w["id"], owner=w["display_name"], phone=w["phone"],
                   ghana_card=w["ghana_card"], balance=w["balance"], recent=history)


# ---------------------------------------------------------------- transfers
@app.post("/api/v1/transfers")
def transfer():
    user, err = need_auth()
    if err:
        return err
    body = request.get_json(force=True, silent=True) or {}
    src, dst = body.get("from_wallet"), body.get("to_wallet")
    try:
        amount = float(body.get("amount"))
    except (TypeError, ValueError):
        return jsonify(error="bad amount"), 400

    owner = db().execute("SELECT user_id FROM wallets WHERE id = ?", (src,)).fetchone()
    if owner is None or owner["user_id"] != user["id"]:
        return jsonify(error="not your wallet"), 403
    if db().execute("SELECT 1 FROM wallets WHERE id = ?", (dst,)).fetchone() is None:
        return jsonify(error="unknown destination"), 404

    if MODE == "fixed":
        if not (amount > 0) or amount != round(amount, 2):
            return jsonify(error="amount must be a positive value in pesewas"), 400
        if amount > KYC_LIMITS[user["kyc_tier"]]:
            return jsonify(error="over daily limit"), 403
        with transfer_lock:
            conn = db()
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE wallets SET balance = balance - ? WHERE id = ? AND balance >= ?",
                (amount, src, amount))
            if cur.rowcount != 1:
                conn.execute("ROLLBACK")
                return jsonify(error="insufficient funds"), 409
            conn.execute("UPDATE wallets SET balance = balance + ? WHERE id = ?", (amount, dst))
            conn.execute("INSERT INTO transfers (src, dst, amount, ts) VALUES (?,?,?,?)",
                         (src, dst, amount, time.time()))
            conn.execute("COMMIT")
    else:
        # vulnerable: no sign check, and a read-then-write balance update with no lock
        if amount > KYC_LIMITS[user["kyc_tier"]]:
            return jsonify(error="over daily limit"), 403
        balance = db().execute("SELECT balance FROM wallets WHERE id = ?", (src,)).fetchone()["balance"]
        if balance < amount:
            return jsonify(error="insufficient funds"), 409
        time.sleep(0.05)  # stands in for a slow call to a fraud or ledger service
        db().execute("UPDATE wallets SET balance = ? WHERE id = ?", (balance - amount, src))
        db().execute("UPDATE wallets SET balance = balance + ? WHERE id = ?", (amount, dst))
        db().execute("INSERT INTO transfers (src, dst, amount, ts) VALUES (?,?,?,?)",
                     (src, dst, amount, time.time()))

    new_bal = db().execute("SELECT balance FROM wallets WHERE id = ?", (src,)).fetchone()["balance"]
    return jsonify(status="sent", amount=amount, balance=new_bal)


@app.get("/api/v1/health")
def health():
    return jsonify(status="ok", mode=MODE)


if __name__ == "__main__":
    init_db()
    print(f"SikaPay Lab running in {MODE.upper()} mode on http://127.0.0.1:{PORT}  (db: {DB_PATH})")
    app.run(host="127.0.0.1", port=PORT, threaded=True)
