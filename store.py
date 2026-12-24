"""SQLite storage. Every query is parameterized, no exceptions."""
import hashlib
import os
import shutil
import sqlite3
import time

import logic

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guardian.db")


def connect(path=None):
    conn = sqlite3.connect(path or DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path=None):
    conn = connect(path)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, pass_hash TEXT,
        role TEXT, totp_secret TEXT DEFAULT '', failed INTEGER DEFAULT 0,
        locked_until REAL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sites(
        id INTEGER PRIMARY KEY, name TEXT, url TEXT, owner TEXT,
        headline TEXT, seo_title TEXT, seo_description TEXT,
        lcp_before REAL, inp_before REAL, cls_before REAL,
        lcp_after REAL, inp_after REAL, cls_after REAL,
        last_backup TEXT DEFAULT '', backup_tested INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS checks(
        site_id INTEGER, kind TEXT, idx INTEGER, done INTEGER,
        PRIMARY KEY(site_id, kind, idx));
    CREATE TABLE IF NOT EXISTS updates(
        id INTEGER PRIMARY KEY, site_id INTEGER, item TEXT, kind TEXT,
        backup_done INTEGER DEFAULT 0, staging_done INTEGER DEFAULT 0,
        applied INTEGER DEFAULT 0, regression_done INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS feedback(
        id INTEGER PRIMARY KEY, site_id INTEGER, author TEXT, note TEXT,
        question TEXT, priority INTEGER, status TEXT DEFAULT 'open');
    CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY, at REAL, actor TEXT, action TEXT, detail TEXT);
    """)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed(conn)
    conn.commit()
    return conn


def add_user(conn, username, password, role):
    problems = logic.password_problems(password, username)
    if problems:
        raise ValueError(" ".join(problems))
    salt, digest = logic.hash_password(password)
    conn.execute("INSERT INTO users(username,salt,pass_hash,role) VALUES(?,?,?,?)",
                 (username, salt, digest, role))
    conn.commit()


def seed(conn):
    # Demo accounts for a local run. Change them before any real use.
    add_user(conn, "nadia.ops", "River-Stone-42!Guard", "admin")
    add_user(conn, "omar.edits", "Cairo-Breeze-77!Edit", "editor")
    add_user(conn, "sara.view", "Quiet-Window-19!Look", "viewer")

    sites = [
        ("Nile Roasters", "https://nileroasters.example", "Hossam, cafe owner",
         "Fresh beans roasted in Cairo, delivered this week",
         "Nile Roasters | Fresh Coffee Beans in Cairo",
         "Small-batch coffee beans roasted in Cairo and delivered across Egypt. Order online or message us on WhatsApp.",
         4.6, 420, 0.31, 2.1, 160, 0.04, "2026-12-23", 1),
        ("Delta Dental Clinic", "https://deltadental.example", "Dr. Mona",
         "Book a checkup in under a minute",
         "Delta Dental Clinic | Dentist in Mansoura",
         "Family dental clinic in Mansoura. Checkups, cleaning and implants with online booking and evening hours.",
         3.4, 280, 0.18, 2.4, 190, 0.08, "2026-12-20", 0),
        ("Sahara Tours", "https://saharatours.example", "Karim, tour operator",
         "Desert trips from Cairo every Friday",
         "Sahara Tours | Desert Trips from Cairo",
         "Guided desert trips from Cairo every Friday. Small groups, pickup from your hotel, book your seat online.",
         5.2, 510, 0.42, 3.1, 260, 0.15, "", 0),
    ]
    for site in sites:
        conn.execute(
            "INSERT INTO sites(name,url,owner,headline,seo_title,seo_description,"
            "lcp_before,inp_before,cls_before,lcp_after,inp_after,cls_after,"
            "last_backup,backup_tested) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", site)
    # How far each site has got: site 1 nearly done, site 3 barely started.
    progress = {1: (9, 14), 2: (7, 10), 3: (3, 5)}
    for site_id, (owasp_done, wp_done) in progress.items():
        for idx in range(len(logic.OWASP)):
            conn.execute("INSERT INTO checks VALUES(?,?,?,?)",
                         (site_id, "owasp", idx, 1 if idx < owasp_done else 0))
        for idx in range(len(logic.WP_STEPS)):
            conn.execute("INSERT INTO checks VALUES(?,?,?,?)",
                         (site_id, "wp", idx, 1 if idx < wp_done else 0))
    updates = [
        (1, "WooCommerce 9.4", "plugin"), (1, "Contact Form 7", "plugin"),
        (2, "WordPress core 6.8", "core"), (2, "Astra theme", "theme"),
        (3, "Elementor", "plugin"), (3, "WordPress core 6.8", "core"),
    ]
    conn.executemany("INSERT INTO updates(site_id,item,kind) VALUES(?,?,?)", updates)
    feedback = [
        (1, "Hossam", "Make the homepage pop more", logic.SPECIFIC_QUESTIONS[0], 3),
        (2, "Dr. Mona", "Patients cannot find the booking button on mobile",
         logic.SPECIFIC_QUESTIONS[1], 1),
        (3, "Karim", "Price for Friday trip is wrong on the tours page",
         logic.SPECIFIC_QUESTIONS[4], 2),
    ]
    conn.executemany(
        "INSERT INTO feedback(site_id,author,note,question,priority) VALUES(?,?,?,?,?)",
        feedback)
    log(conn, "system", "seed", "Demo sites and accounts created")


def log(conn, actor, action, detail):
    conn.execute("INSERT INTO audit(at,actor,action,detail) VALUES(?,?,?,?)",
                 (time.time(), actor, action, detail))
    conn.commit()


def get_user(conn, username):
    return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def record_login_result(conn, user, ok, now=None):
    now = time.time() if now is None else now
    if ok:
        conn.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (user["id"],))
    else:
        failed = user["failed"] + 1
        locked = logic.next_lockout(failed, now) or 0
        conn.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                     (failed, locked, user["id"]))
    conn.commit()


def list_sites(conn):
    return conn.execute("SELECT * FROM sites ORDER BY id").fetchall()


def get_site(conn, site_id):
    return conn.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()


def check_flags(conn, site_id, kind, total):
    rows = conn.execute("SELECT idx,done FROM checks WHERE site_id=? AND kind=?",
                        (site_id, kind)).fetchall()
    flags = [False] * total
    for row in rows:
        flags[row["idx"]] = bool(row["done"])
    return flags


def set_check(conn, site_id, kind, idx, done):
    conn.execute("INSERT INTO checks VALUES(?,?,?,?) "
                 "ON CONFLICT(site_id,kind,idx) DO UPDATE SET done=excluded.done",
                 (site_id, kind, idx, 1 if done else 0))
    conn.commit()


def site_updates(conn, site_id):
    return conn.execute("SELECT * FROM updates WHERE site_id=? ORDER BY id",
                        (site_id,)).fetchall()


def set_update_step(conn, update_id, column):
    if column not in ("backup_done", "staging_done", "applied", "regression_done"):
        raise ValueError("unknown step")
    conn.execute(f"UPDATE updates SET {column}=1 WHERE id=?", (update_id,))
    conn.commit()


def site_feedback(conn, site_id):
    return conn.execute(
        "SELECT * FROM feedback WHERE site_id=? ORDER BY priority, id",
        (site_id,)).fetchall()


def add_feedback(conn, site_id, author, note, question, priority):
    conn.execute("INSERT INTO feedback(site_id,author,note,question,priority) "
                 "VALUES(?,?,?,?,?)", (site_id, author, note, question, priority))
    conn.commit()


def close_feedback(conn, feedback_id):
    conn.execute("UPDATE feedback SET status='done' WHERE id=?", (feedback_id,))
    conn.commit()


def save_content(conn, site_id, headline, seo_title, seo_description):
    conn.execute("UPDATE sites SET headline=?, seo_title=?, seo_description=? WHERE id=?",
                 (headline, seo_title, seo_description, site_id))
    conn.commit()


def recent_audit(conn, limit=30):
    return conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?",
                        (limit,)).fetchall()


def make_backup(conn, folder):
    """Copy the database, hash the copy, and prove it opens again."""
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = os.path.join(folder, f"guardian-{stamp}.db")
    source = conn.execute("PRAGMA database_list").fetchone()[2]
    conn.commit()
    shutil.copyfile(source, target)
    with open(target, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    check = sqlite3.connect(target)
    tables = check.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
    sites = check.execute("SELECT COUNT(*) FROM sites").fetchone()[0]
    check.close()
    return {"file": os.path.basename(target), "sha256": digest,
            "tables": tables, "sites": sites, "restore_ok": tables >= 6}
