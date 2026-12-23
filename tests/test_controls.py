"""weekly labs"""

import importlib.util
import logging
import os
import sqlite3
import pytest

from conftest import PROJECT, db_rows, login, post



def test_search_allowlist_rejects_sql_injection_text(client):
    login(client, "alice")
    assert client.get("/books?q=' OR '1'='1").status_code == 400
    assert client.get("/books?q=" + "a" * 41).status_code == 400
    assert client.get("/books?q=pride").status_code == 200


def test_search_query_is_parameterized(appmod, client, monkeypatch):
    """Even if the allowlist were bypassed, the quote is treated as plain text."""
    monkeypatch.setattr(appmod, "SEARCH_RE", ".*")          
    login(client, "alice")
    body = client.get("/books", query_string={"q": "' OR '1'='1"}).get_data(as_text=True)
    assert "No books found." in body                        
    assert "Pride and Prejudice" in client.get("/books").get_data(as_text=True)   

def test_login_username_allowlist(client):
    resp = login(client, "alice' --", "x")
    assert resp.status_code == 400


def test_admin_filter_allowlist(client):
    login(client, "admin")
    assert client.get("/admin/records?user=bob;DROP").status_code == 400


def test_html_in_data_is_escaped(appmod, client):
    con = sqlite3.connect(appmod.DB)
    con.execute("INSERT INTO books (title, author, copies) VALUES (?, ?, 1)",
                ("<script>alert(1)</script>", "X. Test"))
    con.commit()
    con.close()
    login(client, "alice")
    body = client.get("/books").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body



def test_app_refuses_to_start_without_secrets(monkeypatch):
    monkeypatch.delenv("SECRET_KEY")
    monkeypatch.delenv("PORTAL_DATA_KEY")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: None)   
    spec = importlib.util.spec_from_file_location("app_without_keys", os.path.join(PROJECT, "app.py"))
    module = importlib.util.module_from_spec(spec)
    with pytest.raises(SystemExit):
        spec.loader.exec_module(module)


def test_debug_off_and_single_safe_error_page(appmod, client, monkeypatch):
    assert appmod.app.debug is False

    real_render = appmod.render_template

    def crash(name, **context):                             
        if name == "books.html":
            raise RuntimeError("internal-detail-xyz")
        return real_render(name, **context)

    monkeypatch.setattr(appmod, "render_template", crash)
    login(client, "alice")
    resp = client.get("/books")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "internal-detail-xyz" not in body and "Traceback" not in body
    assert "Something went wrong." in body
    assert "Error 404" in client.get("/nope").get_data(as_text=True)    


def test_logs_never_contain_the_password(client, caplog):
    caplog.set_level(logging.INFO)
    login(client, "alice", "WrongPassword!99")
    login(client, "alice")
    assert "login failed: user=alice" in caplog.text
    assert "WrongPassword!99" not in caplog.text and "Alice#Pass1" not in caplog.text



def test_passwords_are_hashed(appmod):
    stored = db_rows(appmod, "SELECT password_hash FROM users WHERE username = 'alice'")[0][0]
    assert "Alice#Pass1" not in stored
    assert stored.startswith(("scrypt:", "pbkdf2:"))


def test_phone_is_encrypted_at_rest_but_shown_to_owner(appmod, client):
    raw = db_rows(appmod, "SELECT phone_enc FROM users WHERE username = 'alice'")[0][0]
    assert "750" not in raw                                  
    login(client, "alice")
    assert "0750 000 0001" in client.get("/profile").get_data(as_text=True)



def test_session_cookie_flags(client):
    resp = login(client, "alice")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_logout_ends_the_session(client):
    login(client, "alice")
    assert client.get("/my-loans").status_code == 200
    post(client, "/logout")
    assert client.get("/my-loans").status_code == 302       


def test_pages_need_login(client):
    for url in ("/books", "/my-loans", "/profile", "/admin/records"):
        assert client.get(url).status_code == 302



def test_user_sees_only_own_loans(appmod, client):
    login(client, "alice")
    post(client, "/borrow/1")
    assert "Pride and Prejudice" in client.get("/my-loans").get_data(as_text=True)

    bob = appmod.app.test_client()
    login(bob, "bob")
    assert "Pride and Prejudice" not in bob.get("/my-loans").get_data(as_text=True)


def test_cannot_return_someone_elses_loan(appmod, client):
    login(client, "alice")
    post(client, "/borrow/1")
    loan_id = db_rows(appmod, "SELECT id FROM loans")[0][0]

    bob = appmod.app.test_client()
    login(bob, "bob")
    assert post(bob, "/return/%d" % loan_id, page="/my-loans").status_code == 404
    assert db_rows(appmod, "SELECT returned_at FROM loans")[0][0] is None



def test_borrow_and_return_changes_availability(appmod, client):
    login(client, "alice")
    post(client, "/borrow/2")                               
    bob = appmod.app.test_client()
    login(bob, "bob")
    assert post(bob, "/borrow/2").status_code == 302         
    assert len(db_rows(appmod, "SELECT id FROM loans")) == 1  

    loan_id = db_rows(appmod, "SELECT id FROM loans")[0][0]
    post(client, "/return/%d" % loan_id, page="/my-loans")
    post(bob, "/borrow/2")
    assert len(db_rows(appmod, "SELECT id FROM loans WHERE returned_at IS NULL")) == 1


def test_cannot_borrow_the_same_book_twice(appmod, client):
    login(client, "alice")
    post(client, "/borrow/1")
    post(client, "/borrow/1")
    assert len(db_rows(appmod, "SELECT id FROM loans")) == 1
