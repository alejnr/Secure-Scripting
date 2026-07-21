


from flask import Flask, request, session, abort
import sqlite3, bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = "CHANGE_THIS_SECRET_KEY"

# ✅ Rate limiter setup (limits repeated login attempts)
limiter = Limiter(app, key_func=get_remote_address, default_limits=["5 per minute"])

def get_db():
    return sqlite3.connect("accounts.db")

@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")  # <-- 🔒 blocks after 5 tries/min per IP
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "").encode("utf-8")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT password_hash FROM users WHERE username=?", (username,))
    row = cur.fetchone()
    conn.close()

    if row and bcrypt.checkpw(password, row[0]):
        session["user"] = username
        return f"✅ Login successful for {username}"
    return abort(401)  # Return HTTP 401 after failed attempt




# simple_secure_login.py
from flask import Flask, request
import sqlite3, bcrypt, time

app = Flask(__name__)

def get_db():
    return sqlite3.connect("accounts.db")

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "").encode("utf-8")

    conn = get_db()
    cur = conn.cursor()
    # ✅ Parameterized query prevents SQL Injection
    cur.execute("SELECT password_hash FROM users WHERE username=?", (username,))
    row = cur.fetchone()
    conn.close()

    # ✅ Simulated simple brute-force delay (1 second wait after each try)
    time.sleep(1)

    if row and bcrypt.checkpw(password, row[0]):
        return "✅ Login successful"
    else:
        return "❌ Login failed – please wait before trying again", 401

if __name__ == "__main__":
    app.run()







# secure_script2.py

from flask import Flask, request, session, abort, render_template_string
from markupsafe import escape

app = Flask(__name__)
# In production keep this secret in an environment variable
app.secret_key = "CHANGE_THIS_SECRET_KEY"

# simple in-memory "database" for demo purposes
accounts = {"user1": "account1", "user2": "account2"}

# Simple login endpoint (POST)
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    # minimal auth: check username exists
    if username in accounts:
        session["user"] = username
        return f"Logged in as {escape(username)}"
    return abort(401)

# Account page — requires session and escapes user input
@app.route("/account")
def account():
    if "user" not in session:
        return abort(401)  # not authenticated
    # escape any user-supplied query param to prevent XSS
    user_input = escape(request.args.get("data", session["user"]))
    account_info = accounts.get(session["user"], "No account found")
    # using render_template_string to show safe, escaped output without external files
    tpl = "<p>Welcome, {{ name }}! Account: {{ acct }}</p>"
    return render_template_string(tpl, name=user_input, acct=account_info)

if __name__ == "__main__":
    # do NOT run with debug=True in production
    app.run()





# secure_script2_nosession.py

from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

accounts = {
    "user1": "account1",
    "user2": "account2",
}

@app.route("/account")
def account():
    # ✅ Escape user input to prevent XSS
    user_input = escape(request.args.get("user", "guest"))

    # ✅ Safely look up the account (no SQL injection possible)
    account = accounts.get(user_input, "Account not found")

    # ✅ Use escaped HTML output
    return f"<p>Welcome, {user_input}! Your account: {account}</p>"

if __name__ == "__main__":
    app.run()





# secure_password_creation.py

import bcrypt, sqlite3

def create_user(username, plain_pw):
    # ✅ Generate a salted hash for the password
    salt = bcrypt.gensalt(rounds=12)
    pw_hash = bcrypt.hashpw(plain_pw.encode("utf-8"), salt)

    # ✅ Store only the hashed password, never the plain text
    conn = sqlite3.connect("accounts.db")
    cur = conn.cursor()
    cur.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, pw_hash))
    conn.commit()
    conn.close()

# Example usage:
# create_user("user1", "StrongPass@123")

class User: ...
def collect_user_data(user): return user.data
