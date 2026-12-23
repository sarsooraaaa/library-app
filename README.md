# Library app (secure software project)

Students borrow and return books and see what is available. Admins see all loan records.
Python, Flask, Jinja, SQLite, pytest. Invented data only; attacks target only this app on localhost.

## Run (Windows PowerShell)

```
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Open `.env` and put your own two keys in it (the commands that make them are inside `.env.example`).
Then create the database and start the app:

```
python init_db.py       # creates library.db with the test data (run it again to reset the data)
python app.py           # http://127.0.0.1:5000   (debug is off)
python -m pytest -q     # 28 tests
```

## Test accounts (invented)

| Username | Password     | Role    |
|----------|--------------|---------|
| alice    | Alice#Pass1  | student |
| bob      | Bob#Pass2   | student |
| admin    | Admin#Pass33 | admin   |

## Routes

`/` `/login` `/logout` `/books` `/borrow/<id>` `/return/<id>` `/my-loans` `/profile` `/admin/records`

## The 3 new concepts and the live attack demo

Each defence has an environment switch. OFF exists only to show the attack working.

| Concept | Switch | Attack (terminal) |
|---------|--------|-------------------|
| Role-based access control | `RBAC=off` | `python demo_attacks.py rbac` |
| CSRF token on every POST | `CSRF=off` | `python demo_attacks.py csrf` |
| Login rate limiting | `RATE_LIMIT=off` | `python demo_attacks.py bruteforce` |

Use two terminals, both in this folder with the venv active. Terminal 1 runs the app, terminal 2 runs the attack.

1. Terminal 1: `python init_db.py`, then `$env:RBAC="off"; python app.py` 
2. Terminal 2: `python demo_attacks.py rbac`  ->  SUCCEEDED
3. Terminal 1: Ctrl+C, then `Remove-Item Env:RBAC`, `python init_db.py`, `python app.py`
4. Terminal 2: `python demo_attacks.py rbac`  ->  BLOCKED

Repeat for CSRF (`$env:CSRF="off"`) and rate limiting (`$env:RATE_LIMIT="off"`). Switch only one at a time.

## Files

- `app.py` the whole app in one flat file, written like the labs
- `init_db.py` creates the database and test data
- `templates/` Jinja pages, one shared `error.html`
- `tests/test_controls.py` controls from the labs; `tests/test_new_concepts.py` the 3 new concepts, each OFF then ON
- `demo_attacks.py` terminal attack demo

