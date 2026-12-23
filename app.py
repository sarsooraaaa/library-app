import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, session
from werkzeug.security import check_password_hash


load_dotenv()
SECRET_KEY = os.environ.get("SECRET_KEY")
DATA_KEY = os.environ.get("PORTAL_DATA_KEY")
if not SECRET_KEY or not DATA_KEY:
    raise SystemExit("Missing secrets: check your .env file")
box = Fernet(DATA_KEY)


RBAC_ON = os.environ.get("RBAC", "on").lower() != "off"
CSRF_ON = os.environ.get("CSRF", "on").lower() != "off"
RATE_LIMIT_ON = os.environ.get("RATE_LIMIT", "on").lower() != "off"

DB = "library.db"
USERNAME_RE = r"[a-z0-9_]{3,20}"      
SEARCH_RE = r"[A-Za-z0-9 ]{0,40}"     
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 60

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True      
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "off") == "on" 
app.config["PERMANENT_SESSION_LIFETIME"] = 1800   
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024      
app.logger.setLevel(logging.INFO)

failed = {}  



@app.before_request
def check_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)    
    if request.method == "POST" and CSRF_ON:
        sent = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent.encode(), session["csrf_token"].encode()):
            app.logger.warning("CSRF check failed on %s", request.path)
            abort(400)


@app.route("/")
def home():
    if "user_id" in session:
        return redirect("/books")
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not re.fullmatch(USERNAME_RE, username) or len(password) > 128:
            return render_template("login.html", error="Invalid input."), 400

        
        key = str(request.remote_addr) + "/" + username
        now = time.time()
        recent = [t for t in failed.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        failed[key] = recent
        if RATE_LIMIT_ON and len(recent) >= LOGIN_MAX_FAILURES:
            app.logger.warning("login blocked by rate limit: user=%s", username)
            return render_template("login.html", error="Too many attempts. Wait a minute."), 429

        db = sqlite3.connect(DB)
        user = db.execute("SELECT id, username, role, password_hash FROM users WHERE username = ?",
                          (username,)).fetchone()
        db.close()
        if user is None or not check_password_hash(user[3], password):
            failed[key].append(now)
            app.logger.info("login failed: user=%s", username)    # never log the password
            return render_template("login.html", error="Wrong username or password."), 401

        failed.pop(key, None)
        session.clear()                       
        session["user_id"] = user[0]
        session["username"] = user[1]
        session["role"] = user[2]             
        session.permanent = True
        app.logger.info("login ok: user=%s", username)
        return redirect("/books")
    return render_template("login.html", error=None)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


@app.route("/books")
def books():
    if "user_id" not in session:
        return redirect("/login")
    text = request.args.get("q", "")
    if not re.fullmatch(SEARCH_RE, text):
        abort(400)
    like = "%" + text + "%"
    db = sqlite3.connect(DB)
    
    rows = db.execute(
        """SELECT id, title, author, copies,
                  copies - (SELECT COUNT(*) FROM loans
                            WHERE loans.book_id = books.id AND returned_at IS NULL)
           FROM books WHERE title LIKE ? OR author LIKE ? ORDER BY title""",
        (like, like)).fetchall()
    db.close()
    return render_template("books.html", books=rows, q=text)


@app.route("/borrow/<int:book_id>", methods=["POST"])
def borrow(book_id):
    if "user_id" not in session:
        return redirect("/login")
    db = sqlite3.connect(DB)
    book = db.execute("SELECT title, copies FROM books WHERE id = ?", (book_id,)).fetchone()
    if book is None:
        db.close()
        abort(404)
    out = db.execute("SELECT COUNT(*) FROM loans WHERE book_id = ? AND returned_at IS NULL",
                     (book_id,)).fetchone()[0]
    mine = db.execute("SELECT COUNT(*) FROM loans WHERE book_id = ? AND user_id = ? AND returned_at IS NULL",
                      (book_id, session["user_id"])).fetchone()[0]
    if mine > 0:
        flash("You already have this book.")
    elif out >= book[1]:
        flash("No copy of that book is available.")
    else:
        db.execute("INSERT INTO loans (user_id, book_id, borrowed_at) VALUES (?, ?, ?)",
                   (session["user_id"], book_id, datetime.now().strftime("%Y-%m-%d %H:%M")))
        db.commit()
        flash("Borrowed: " + book[0])
    db.close()
    return redirect("/books")


@app.route("/return/<int:loan_id>", methods=["POST"])
def return_book(loan_id):
    if "user_id" not in session:
        return redirect("/login")
    db = sqlite3.connect(DB)
    
    cur = db.execute(
        "UPDATE loans SET returned_at = ? WHERE id = ? AND user_id = ? AND returned_at IS NULL",
        (datetime.now().strftime("%Y-%m-%d %H:%M"), loan_id, session["user_id"]))
    db.commit()
    changed = cur.rowcount
    db.close()
    if changed == 0:
        abort(404)                  
    flash("Book returned.")
    return redirect("/my-loans")


@app.route("/my-loans")
def my_loans():
    if "user_id" not in session:
        return redirect("/login")
    db = sqlite3.connect(DB)
    rows = db.execute(
        """SELECT loans.id, books.title, loans.borrowed_at, loans.returned_at
           FROM loans JOIN books ON books.id = loans.book_id
           WHERE loans.user_id = ? ORDER BY loans.id DESC""",
        (session["user_id"],)).fetchall()
    db.close()
    return render_template("my_loans.html", loans=rows)


@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect("/login")
    db = sqlite3.connect(DB)
    row = db.execute("SELECT phone_enc FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    db.close()
    phone = box.decrypt(row[0].encode()).decode()      
    return render_template("profile.html", phone=phone)


@app.route("/admin/records")
def admin_records():
    if "user_id" not in session:
        return redirect("/login")
    db = sqlite3.connect(DB)
    role = db.execute("SELECT role FROM users WHERE id = ?", (session["user_id"],)).fetchone()[0]
    if RBAC_ON and role != "admin":
        db.close()
        app.logger.warning("forbidden: user=%s path=%s", session["username"], request.path)
        abort(403)
    who = request.args.get("user", "")
    if who and not re.fullmatch(USERNAME_RE, who):
        db.close()
        abort(400)
    rows = db.execute(
        """SELECT loans.id, users.username, books.title, loans.borrowed_at, loans.returned_at
           FROM loans JOIN users ON users.id = loans.user_id
                      JOIN books ON books.id = loans.book_id
           WHERE (? = '' OR users.username = ?) ORDER BY loans.id DESC""",
        (who, who)).fetchall()
    db.close()
    return render_template("admin_records.html", loans=rows, who=who)


@app.errorhandler(Exception)
def error_page(e):
    code = getattr(e, "code", 500)          
    if code == 500:
        app.logger.exception("Unhandled error")     
    messages = {400: "Bad request.", 403: "You are not allowed to do that.",
                404: "Not found.", 405: "Method not allowed."}
    message = messages.get(code, "Something went wrong.")
    return render_template("error.html", code=code, message=message), code


if __name__ == "__main__":
    if not os.path.exists(DB):
        raise SystemExit("No database yet: run  python init_db.py  first.")
    app.run(debug=False)                    
