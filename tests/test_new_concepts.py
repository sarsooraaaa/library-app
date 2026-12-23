"""The 3 new concepts. Each one is proved twice: defence OFF (attack works) and defence ON (attack blocked)."""
from conftest import db_rows, login, post

# RBAC
def test_rbac_off_student_can_read_admin_records(appmod, client, monkeypatch):
    monkeypatch.setattr(appmod, "RBAC_ON", False)
    login(client, "alice")
    assert client.get("/admin/records").status_code == 200         


def test_rbac_on_student_is_blocked_admin_allowed(appmod, client):
    login(client, "alice")
    assert client.get("/admin/records").status_code == 403          

    admin = appmod.app.test_client()
    login(admin, "admin")
    assert admin.get("/admin/records").status_code == 200           


def test_rbac_on_anonymous_is_sent_to_login(client):
    assert client.get("/admin/records").status_code == 302


## csrf 
def forged_borrow(client):
    """What the attacker's page does: a POST with the victim's cookie but NO token."""
    return client.post("/borrow/1", data={})


def test_csrf_off_forged_request_borrows_a_book(appmod, client, monkeypatch):
    monkeypatch.setattr(appmod, "CSRF_ON", False)
    login(client, "alice")
    forged_borrow(client)
    assert len(db_rows(appmod, "SELECT id FROM loans")) == 1        


def test_csrf_on_forged_request_is_rejected(appmod, client):
    login(client, "alice")
    assert forged_borrow(client).status_code == 400                
    assert db_rows(appmod, "SELECT id FROM loans") == []


def test_csrf_on_wrong_token_is_rejected_and_right_token_works(appmod, client):
    login(client, "alice")
    assert client.post("/borrow/1", data={"csrf_token": "0" * 32}).status_code == 400
    assert post(client, "/borrow/1").status_code == 302            
    assert len(db_rows(appmod, "SELECT id FROM loans")) == 1


def test_csrf_on_login_and_logout_forms_are_protected_too(client):
    assert client.post("/login", data={"username": "alice", "password": "Alice#Pass1"}).status_code == 400
    login(client, "alice")
    assert client.post("/logout", data={}).status_code == 400


# login rate 
WORDLIST = ["123456", "password", "qwerty", "letmein", "library", "Alice#Pass1"]  


def brute_force(client):
    """Try each guess; return how many tries it took to log in, or None if blocked/never."""
    for tries, guess in enumerate(WORDLIST, start=1):
        resp = login(client, "alice", guess)
        if resp.status_code == 302:
            return tries
        if resp.status_code == 429:
            return None
    return None


def test_rate_limit_off_brute_force_finds_the_password(appmod, client, monkeypatch):
    monkeypatch.setattr(appmod, "RATE_LIMIT_ON", False)
    assert brute_force(client) == 6                                  


def test_rate_limit_on_brute_force_is_blocked(client):
    assert brute_force(client) is None                               
    assert login(client, "alice").status_code == 429


def test_rate_limit_on_normal_user_is_not_affected(client):
    login(client, "alice", "wrong-1")
    login(client, "alice", "wrong-2")
    assert login(client, "alice").status_code == 302                


def test_rate_limit_is_per_username(client):
    for guess in WORDLIST[:5]:
        login(client, "alice", guess)
    assert login(client, "alice").status_code == 429                
    assert login(client, "bob").status_code == 302                  
