# SecureSite Guardian

Small businesses lose their websites to boring things: one outdated plugin, one weak password, one backup nobody ever tried to restore. I built this dashboard to keep those doors shut for three client sites at once, and to show the owner in plain words what is still open.

![Dashboard](screenshot.png)

## The problem

A cafe, a dental clinic and a tour operator each had a website and no idea which of them was safe. Updates waited for months. Feedback arrived as "make it pop". Nobody could say when the last backup ran, or whether it would restore.

## What I built

- A security score per site from two checklists: the OWASP Top 10 review, and a 15-step WordPress hardening list grouped into software, logins, server config, and recovery. When time is short the dashboard names the three steps to do today: update everything, turn on two-factor authentication, set up off-site backups.
- Real login protection, not a picture of it. Passwords are hashed with PBKDF2, weak passwords are refused, five failed tries lock the account for 15 minutes, roles are least-privilege (admin, editor, viewer), and two-factor codes use standard TOTP. Every form carries a CSRF token, every query is parameterized, and all output is escaped.
- A monthly update routine that will not let you skip steps: full backup first, staging second, one update at a time, then check the home page and the contact form customers depend on.
- Backups that prove themselves. One click copies the database, hashes the copy with SHA-256, and opens it again to count the tables before calling it a backup.
- Mobile speed before and after, graded against the numbers Google calls good: LCP up to 2.5s, INP up to 200ms, CLS up to 0.1. Each fix gets retested so you can see what moved.
- Client feedback in one place, asked with specific questions instead of "thoughts?". Vague notes get flagged with the question to ask back, and anything blocking sales sorts to the top.
- The client edits their own headline and search listing (SEO title and meta description, length-checked) without touching code.
- An activity log for logins, checklist changes, updates, backups and edits, so an attack never happens unseen.

The whole app is Python standard library plus SQLite. No dependencies means a smaller supply chain to watch, which is itself one of the OWASP items.

## The result

On the demo data, Nile Roasters sits at 93% of the hardening checklist with a restore-tested backup, while Sahara Tours is at 33% with no backup on record. That gap is the first conversation with the client, and it is a short one. 35 automated tests cover the lockout, password rules, TOTP, role limits, injection and XSS attempts, the update gate, feedback sorting, backup verification, and the full login flow.

## Run it

```
python3 app.py
```

Open http://127.0.0.1:5000 and sign in with a demo account:

- Admin: `nadia.ops` / `River-Stone-42!Guard`
- Editor: `omar.edits` / `Cairo-Breeze-77!Edit`
- Viewer: `sara.view` / `Quiet-Window-19!Look`

These are local demo accounts. Change them before any real use, and only ever test a site you own or have written permission to test.

## Tests

```
python3 -m unittest discover -s tests
```

## Layout

- `logic.py` — the rules: checklists, password policy, lockout, TOTP, speed grades, update gate, feedback sorting.
- `store.py` — SQLite storage, parameterized queries only, backup and restore check.
- `app.py` — pages, sessions, CSRF, security headers. Responsive, works on a phone.
