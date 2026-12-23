import os
import re
import sqlite3
import sys

import pytest
from cryptography.fernet import Fernet

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT)


os.environ["SECRET_KEY"] = "test-secret-key"
os.environ["PORTAL_DATA_KEY"] = Fernet.generate_key().decode()

import app as app_module 
import init_db  
PASSWORDS = {"alice": "Alice#Pass1", "bob": "Bob#Pass2", "admin": "Admin#Pass33"}


@pytest.fixture
def appmod(tmp_path, monkeypatch):
    path = str(tmp_path / "test.db")
    init_db.make_db(path)                                  
    monkeypatch.setattr(app_module, "DB", path)
    monkeypatch.setattr(app_module, "RBAC_ON", True)
    monkeypatch.setattr(app_module, "CSRF_ON", True)
    monkeypatch.setattr(app_module, "RATE_LIMIT_ON", True)
    app_module.failed.clear()
    return app_module


@pytest.fixture
def client(appmod):
    return appmod.app.test_client()


def get_token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def login(client, username, password=None):
    password = password or PASSWORDS[username]
    token = get_token(client, "/login")
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token})


def post(client, url, page="/books", **data):
    data["csrf_token"] = get_token(client, page)
    return client.post(url, data=data)


def db_rows(appmod, sql, params=()):
    con = sqlite3.connect(appmod.DB)
    rows = con.execute(sql, params).fetchall()
    con.close()
    return rows
