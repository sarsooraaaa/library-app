import os
import sqlite3

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash


USERS = [
    ("alice", "Alice#Pass1", "student", "0750 000 0001"),
    ("bob", "Bob#Pass2", "student", "0750 000 0002"),
    ("admin", "Admin#Pass33", "admin", "0750 000 0003"),
]

BOOKS = [
    ("Pride and Prejudice", "J. Austen", 1),
    ("To Kill a Mockingbird", "H. Lee", 1),
    ("The Hunger Games", "S. Collins", 1),
    ("Dune", "F. Herbert", 1),
    ("The Great Gatsby", "F. Scott Fitzgerald", 1),
]


def make_db(path):
    load_dotenv()
    key = os.environ.get("PORTAL_DATA_KEY")
    if not key:
        raise SystemExit("Missing secrets: check your .env file")
    box = Fernet(key)

    db = sqlite3.connect(path)
    db.execute("DROP TABLE IF EXISTS loans")
    db.execute("DROP TABLE IF EXISTS books")
    db.execute("DROP TABLE IF EXISTS users")
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
               "password_hash TEXT, role TEXT, phone_enc TEXT)")
    db.execute("CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT, author TEXT, copies INTEGER)")
    db.execute("CREATE TABLE loans (id INTEGER PRIMARY KEY, user_id INTEGER, book_id INTEGER, "
               "borrowed_at TEXT, returned_at TEXT)")      

    for username, password, role, phone in USERS:
        
        db.execute("INSERT INTO users (username, password_hash, role, phone_enc) VALUES (?, ?, ?, ?)",
                   (username, generate_password_hash(password), role,
                    box.encrypt(phone.encode()).decode()))
    db.executemany("INSERT INTO books (title, author, copies) VALUES (?, ?, ?)", BOOKS)
    db.commit()
    db.close()


if __name__ == "__main__":
    make_db("library.db")
    print("library.db is ready")
