"""SecureSite Guardian: security, maintenance, speed and feedback for client sites.

Run: python3 app.py   then open http://127.0.0.1:5000
Demo logins are in the README. Standard library only, on purpose:
fewer dependencies means a smaller supply chain to watch.
"""
import html
import os
import secrets
import time
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

import logic
import store

BASE = os.path.dirname(os.path.abspath(__file__))
conn = store.init_db()
sessions = {}  # token -> {"user": username, "role": role, "csrf": str}

CSS = """
*{box-sizing:border-box} body{font-family:Verdana,Geneva,sans-serif;background:#eef1f4;color:#1c2733;margin:0}
header{background:#14324a;color:#fff;padding:20px 28px} header h1{margin:0;font-size:26px}
header p{margin:4px 0 0;opacity:.85} main{max-width:1060px;margin:24px auto;padding:0 16px}
.card{background:#fff;border:1px solid #d5dde4;border-radius:8px;padding:18px 20px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:16px}
h2{margin-top:0;color:#14324a;font-size:19px} h3{color:#14324a}
.tag{background:#dcebf5;border-radius:14px;padding:2px 9px;font-size:12px}
.big{font-size:24px;font-weight:bold;color:#14324a}
table{width:100%;border-collapse:collapse} td,th{padding:7px 8px;border-bottom:1px solid #e4eaef;text-align:left;vertical-align:top}
a{color:#0f5e8c} button{background:#14324a;color:#fff;border:0;border-radius:6px;padding:7px 14px;cursor:pointer}
input,textarea,select{padding:8px;border:1px solid #b9c7d2;border-radius:6px;width:100%;margin:4px 0 10px}
label{font-size:13px;font-weight:bold} .warn{color:#a33b12;font-weight:bold}
.ok{color:#1e7a34;font-weight:bold} .small{font-size:13px;color:#4a5a68}
@media(max-width:640px){header{padding:16px} .big{font-size:20px}}
"""

HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'"),
]


def esc(value):
    return html.escape(str(value), quote=True)


def page(title, body, user=None):
    who = ""
    if user:
        who = (f'<p class="small">Signed in as {esc(user["user"])} ({esc(user["role"])})'
               f' &middot; <a href="/audit">Activity log</a> &middot; <a href="/logout">Log out</a></p>')
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body>'
            f'<header><h1>SecureSite Guardian</h1>'
            f'<p>Security first. Then speed, backups, and a client who can edit their own pages.</p>{who}</header>'
            f'<main>{body}</main></body></html>')


def csrf_field(session):
    return f'<input type="hidden" name="csrf" value="{session["csrf"]}">'


def site_scores(site_id):
    owasp = logic.checklist_score(
        store.check_flags(conn, site_id, "owasp", len(logic.OWASP)))
    wp_flags = store.check_flags(conn, site_id, "wp", len(logic.WP_STEPS))
    wp = logic.checklist_score(wp_flags)
    return owasp, wp, wp_flags


def dashboard(session):
    cards = []
    for site in store.list_sites(conn):
        owasp, wp, wp_flags = site_scores(site["id"])
        todo = logic.start_here(wp_flags)
        alerts = []
        if not site["last_backup"]:
            alerts.append("No backup on record")
        elif not site["backup_tested"]:
            alerts.append("Backup never restore-tested")
        if logic.vital_grade("lcp", site["lcp_after"]) == "poor":
            alerts.append("Mobile load still poor")
        alert_html = "".join(f'<p class="warn">{esc(a)}</p>' for a in alerts)
        todo_html = ""
        if todo:
            todo_html = '<p class="small">Start here: ' + esc("; ".join(todo)) + "</p>"
        cards.append(f"""<div class="card"><h2><a href="/site/{site['id']}">{esc(site['name'])}</a>
          <span class="tag">{esc(site['owner'])}</span></h2>
          <p>Security checklist <span class="big">{wp['percent']}%</span> {esc(wp['grade'])}</p>
          <p class="small">OWASP review {owasp['done']}/{owasp['total']} &middot;
          WordPress steps {wp['done']}/{wp['total']} &middot;
          Last backup {esc(site['last_backup'] or 'never')}</p>
          {alert_html}{todo_html}</div>""")
    body = f'<div class="grid">{"".join(cards)}</div>'
    if logic.can(session["role"], "admin"):
        body += f"""<div class="card"><h2>Backup this dashboard</h2>
        <p class="small">Copies the database, hashes the copy, and opens it again to prove a restore would work.</p>
        <form method="post" action="/backup">{csrf_field(session)}
        <button>Make and verify a backup</button></form></div>"""
    return page("SecureSite Guardian", body, session)


def checklist_rows(site_id, kind, items, flags, session):
    rows = []
    for idx, item in enumerate(items):
        label = item[1] if kind == "owasp" else item[1]
        group = item[0]
        state = '<span class="ok">done</span>' if flags[idx] else '<span class="warn">open</span>'
        action = ""
        if logic.can(session["role"], "admin"):
            verb = "Reopen" if flags[idx] else "Mark done"
            action = (f'<form method="post" action="/check">{csrf_field(session)}'
                      f'<input type="hidden" name="site" value="{site_id}">'
                      f'<input type="hidden" name="kind" value="{kind}">'
                      f'<input type="hidden" name="idx" value="{idx}">'
                      f'<input type="hidden" name="done" value="{0 if flags[idx] else 1}">'
                      f'<button>{verb}</button></form>')
        rows.append(f"<tr><td>{esc(group)}</td><td>{esc(label)}</td><td>{state}</td><td>{action}</td></tr>")
    return "".join(rows)


def site_page(session, site_id, message=""):
    site = store.get_site(conn, site_id)
    if not site:
        return page("Not found", '<div class="card"><h2>Site not found</h2></div>', session)
    owasp_flags = store.check_flags(conn, site_id, "owasp", len(logic.OWASP))
    wp_flags = store.check_flags(conn, site_id, "wp", len(logic.WP_STEPS))
    before = {"lcp": site["lcp_before"], "inp": site["inp_before"], "cls": site["cls_before"]}
    after = {"lcp": site["lcp_after"], "inp": site["inp_after"], "cls": site["cls_after"]}
    vital_rows = "".join(
        f"<tr><td>{esc(r['label'])}</td><td>{r['before']} ({esc(r['before_grade'])})</td>"
        f"<td>{r['after']} ({esc(r['after_grade'])})</td>"
        f"<td>{'moved' if r['moved'] else 'no change'}</td></tr>"
        for r in logic.vitals_report(before, after))

    update_rows = []
    for upd in store.site_updates(conn, site_id):
        gate = logic.update_gate(upd["backup_done"], upd["staging_done"], upd["regression_done"])
        steps = []
        for column, label in (("backup_done", "Backup"), ("staging_done", "Staging"),
                              ("applied", "Apply"), ("regression_done", "Check pages + form")):
            if upd[column]:
                steps.append(f'<span class="ok">{label} done</span>')
            elif logic.can(session["role"], "admin"):
                steps.append(
                    f'<form method="post" action="/update-step" style="display:inline">'
                    f'{csrf_field(session)}<input type="hidden" name="site" value="{site_id}">'
                    f'<input type="hidden" name="update" value="{upd["id"]}">'
                    f'<input type="hidden" name="column" value="{column}">'
                    f'<button>{label}</button></form>')
            else:
                steps.append(f'<span class="small">{label} pending</span>')
        note = f'<p class="small">{esc(gate)}</p>' if gate and not upd["regression_done"] else ""
        update_rows.append(f"<tr><td>{esc(upd['item'])} <span class='tag'>{esc(upd['kind'])}</span>{note}</td>"
                           f"<td>{' &middot; '.join(steps)}</td></tr>")

    feedback_rows = []
    for item in store.site_feedback(conn, site_id):
        sharpen = logic.sharpen_feedback(item["note"])
        extra = f'<p class="small">{esc(sharpen)}</p>' if sharpen else ""
        close = ""
        if item["status"] == "open" and logic.can(session["role"], "editor"):
            close = (f'<form method="post" action="/feedback-close">{csrf_field(session)}'
                     f'<input type="hidden" name="site" value="{site_id}">'
                     f'<input type="hidden" name="feedback" value="{item["id"]}">'
                     f'<button>Mark handled</button></form>')
        feedback_rows.append(
            f"<tr><td>P{item['priority']}</td><td><b>{esc(item['author'])}</b>: {esc(item['note'])}"
            f"<p class='small'>Asked: {esc(item['question'])}</p>{extra}</td>"
            f"<td>{esc(item['status'])}{close}</td></tr>")

    questions = "".join(f'<option>{esc(q)}</option>' for q in logic.SPECIFIC_QUESTIONS)
    content_form = ""
    if logic.can(session["role"], "editor"):
        content_form = f"""<div class="card"><h2>Client content</h2>
        <p class="small">The client edits their own headline and search listing here. No code, no waiting on a developer.</p>
        <form method="post" action="/content">{csrf_field(session)}
        <input type="hidden" name="site" value="{site_id}">
        <label>Headline</label><input name="headline" value="{esc(site['headline'])}">
        <label>SEO title (15-60 characters)</label><input name="seo_title" value="{esc(site['seo_title'])}">
        <label>Meta description (50-160 characters)</label>
        <textarea name="seo_description" rows="2">{esc(site['seo_description'])}</textarea>
        <button>Save content</button></form></div>"""

    msg = f'<div class="card"><p>{esc(message)}</p></div>' if message else ""
    body = f"""{msg}
    <div class="card"><h2>{esc(site['name'])}</h2>
    <p>{esc(site['headline'])}</p>
    <p class="small">{esc(site['url'])} &middot; Owner: {esc(site['owner'])} &middot;
    Last backup: {esc(site['last_backup'] or 'never')}
    {'(restore tested)' if site['backup_tested'] else '(restore not tested)'}</p>
    <p class="small">Search listing: <b>{esc(site['seo_title'])}</b><br>{esc(site['seo_description'])}</p></div>

    <div class="card"><h2>Speed on mobile, before and after</h2>
    <p class="small">Good means LCP up to 2.5s, INP up to 200ms, CLS up to 0.1. Retest after every fix.</p>
    <table><tr><th>Measure</th><th>Before</th><th>After</th><th></th></tr>{vital_rows}</table></div>

    <div class="card"><h2>Monthly updates, one at a time</h2>
    <p class="small">Full backup first, staging second, then one update, then check the home page and the contact form.</p>
    <table>{''.join(update_rows)}</table></div>

    <div class="card"><h2>WordPress hardening, 15 steps</h2>
    <table>{checklist_rows(site_id, 'wp', logic.WP_STEPS, wp_flags, session)}</table></div>

    <div class="card"><h2>OWASP Top 10 review</h2>
    <p class="small">Only test a site you own or have written permission to test.</p>
    <table>{checklist_rows(site_id, 'owasp', logic.OWASP, owasp_flags, session)}</table></div>

    <div class="card"><h2>Client feedback, one place</h2>
    <p class="small">Never ask "thoughts?". Ask one specific question and sort by what blocks sales first.</p>
    <table>{''.join(feedback_rows)}</table>
    <h3>Add a note</h3>
    <form method="post" action="/feedback">{csrf_field(session)}
    <input type="hidden" name="site" value="{site_id}">
    <label>From</label><input name="author" required>
    <label>Note</label><textarea name="note" rows="2" required></textarea>
    <label>Question we asked</label><select name="question">{questions}</select>
    <label><input type="checkbox" name="blocks" value="1" style="width:auto"> This blocks sales or bookings</label><br>
    <button>Save note</button></form></div>
    {content_form}"""
    return page(site["name"], body, session)


def login_page(message=""):
    msg = f'<p class="warn">{esc(message)}</p>' if message else ""
    body = f"""<div class="card"><h2>Sign in</h2>{msg}
    <form method="post" action="/login">
    <label>Username</label><input name="username" autocomplete="username" required>
    <label>Password</label><input name="password" type="password" autocomplete="current-password" required>
    <label>Two-factor code, if enabled</label><input name="code" inputmode="numeric">
    <button>Sign in</button></form>
    <p class="small">Five failed tries lock the account for {logic.LOCKOUT_MINUTES} minutes.
    Every try is written to the activity log.</p></div>"""
    return page("Sign in", body)


def audit_page(session):
    rows = "".join(
        f"<tr><td>{time.strftime('%Y-%m-%d %H:%M', time.localtime(r['at']))}</td>"
        f"<td>{esc(r['actor'])}</td><td>{esc(r['action'])}</td><td>{esc(r['detail'])}</td></tr>"
        for r in store.recent_audit(conn))
    return page("Activity log",
                f'<div class="card"><h2>Activity log</h2><table>{rows}</table></div>', session)


def read_form(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    raw = environ["wsgi.input"].read(length).decode()
    return {k: v[0] for k, v in parse_qs(raw).items()}


def session_of(environ):
    cookie = environ.get("HTTP_COOKIE", "")
    for part in cookie.split(";"):
        if part.strip().startswith("guardian="):
            return sessions.get(part.strip()[len("guardian="):])
    return None


def respond(start_response, body, status="200 OK", extra=()):
    data = body.encode()
    start_response(status, HEADERS + list(extra) + [("Content-Length", str(len(data)))])
    return [data]


def redirect(start_response, where, extra=()):
    return respond(start_response, f'<p>Go to <a href="{where}">{where}</a></p>',
                   "303 See Other", [("Location", where)] + list(extra))


def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    method = environ.get("REQUEST_METHOD", "GET")
    session = session_of(environ)

    if path == "/login" and method == "GET":
        return respond(start_response, login_page())
    if path == "/login" and method == "POST":
        form = read_form(environ)
        user = store.get_user(conn, form.get("username", ""))
        now = time.time()
        if user:
            locked, minutes = logic.lockout_state(user["failed"], user["locked_until"], now)
            if locked:
                store.log(conn, form.get("username", "?"), "login blocked", "account locked")
                return respond(start_response,
                               login_page(f"Account locked. Try again in {minutes} minutes."))
        ok = bool(user) and logic.password_matches(
            form.get("password", ""), user["salt"], user["pass_hash"])
        if ok and user["totp_secret"]:
            ok = logic.totp_matches(user["totp_secret"], form.get("code", ""))
        if not ok:
            if user:
                store.record_login_result(conn, user, False, now)
            store.log(conn, form.get("username", "?"), "login failed", "wrong password or code")
            return respond(start_response, login_page("Wrong username, password or code."))
        store.record_login_result(conn, user, True, now)
        token = secrets.token_urlsafe(32)
        sessions[token] = {"user": user["username"], "role": user["role"],
                           "csrf": secrets.token_urlsafe(24)}
        store.log(conn, user["username"], "login", "signed in")
        cookie = f"guardian={token}; HttpOnly; SameSite=Lax; Path=/"
        return redirect(start_response, "/", [("Set-Cookie", cookie)])

    if not session:
        return redirect(start_response, "/login")
    if path == "/logout":
        store.log(conn, session["user"], "logout", "signed out")
        return redirect(start_response, "/login",
                        [("Set-Cookie", "guardian=; Max-Age=0; Path=/")])

    if method == "POST":
        form = read_form(environ)
        if form.get("csrf") != session["csrf"]:
            store.log(conn, session["user"], "csrf blocked", path)
            return respond(start_response, page("Blocked", '<div class="card"><h2>Form expired. Go back and retry.</h2></div>', session), "403 Forbidden")
        site_id = int(form.get("site") or 0)
        if path == "/check" and logic.can(session["role"], "admin"):
            store.set_check(conn, site_id, form["kind"], int(form["idx"]), form["done"] == "1")
            store.log(conn, session["user"], "checklist",
                      f"site {site_id} {form['kind']} step {int(form['idx']) + 1} -> {form['done']}")
            return redirect(start_response, f"/site/{site_id}")
        if path == "/update-step" and logic.can(session["role"], "admin"):
            store.set_update_step(conn, int(form["update"]), form["column"])
            store.log(conn, session["user"], "update step",
                      f"site {site_id} update {form['update']} {form['column']}")
            return redirect(start_response, f"/site/{site_id}")
        if path == "/feedback":
            priority = logic.feedback_priority(form["note"], form.get("blocks") == "1")
            store.add_feedback(conn, site_id, form["author"], form["note"],
                               form["question"], priority)
            store.log(conn, session["user"], "feedback", f"site {site_id} priority {priority}")
            return redirect(start_response, f"/site/{site_id}")
        if path == "/feedback-close" and logic.can(session["role"], "editor"):
            store.close_feedback(conn, int(form["feedback"]))
            store.log(conn, session["user"], "feedback handled", f"site {site_id}")
            return redirect(start_response, f"/site/{site_id}")
        if path == "/content" and logic.can(session["role"], "editor"):
            problems = logic.seo_problems(form["seo_title"], form["seo_description"])
            if problems:
                return respond(start_response,
                               site_page(session, site_id, " ".join(problems)))
            store.save_content(conn, site_id, form["headline"],
                               form["seo_title"], form["seo_description"])
            store.log(conn, session["user"], "content edited", f"site {site_id}")
            return redirect(start_response, f"/site/{site_id}")
        if path == "/backup" and logic.can(session["role"], "admin"):
            result = store.make_backup(conn, os.path.join(BASE, "backups"))
            store.log(conn, session["user"], "backup",
                      f"{result['file']} sha256 {result['sha256'][:12]} restore_ok={result['restore_ok']}")
            message = (f"Backup {result['file']} written. SHA-256 {result['sha256'][:16]}... "
                       f"Restore check: {result['tables']} tables, {result['sites']} sites, "
                       f"{'opens fine' if result['restore_ok'] else 'FAILED'}.")
            return respond(start_response, page(
                "Backup", f'<div class="card"><h2>Backup verified</h2><p>{esc(message)}</p>'
                          f'<p><a href="/">Back to dashboard</a></p></div>', session))
        return respond(start_response, page("Not allowed",
                       '<div class="card"><h2>Your role cannot do that.</h2></div>', session),
                       "403 Forbidden")

    if path == "/":
        return respond(start_response, dashboard(session))
    if path.startswith("/site/"):
        return respond(start_response, site_page(session, int(path.split("/")[2])))
    if path == "/audit":
        if not logic.can(session["role"], "admin"):
            return respond(start_response, page("Not allowed",
                           '<div class="card"><h2>Admins only.</h2></div>', session), "403 Forbidden")
        return respond(start_response, audit_page(session))
    return respond(start_response, page("Not found", '<div class="card"><h2>Not found</h2></div>', session), "404 Not Found")


if __name__ == "__main__":
    print("SecureSite Guardian on http://127.0.0.1:5000")
    make_server("127.0.0.1", 5000, app).serve_forever()
