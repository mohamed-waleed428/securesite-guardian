"""Rules for SecureSite Guardian.

Each rule here came from a checklist a site owner can point at:
OWASP Top 10, a 15-step WordPress hardening list, a monthly
maintenance routine, Core Web Vitals thresholds, and a short
list of feedback questions that get usable answers.
"""
import base64
import hashlib
import hmac
import re
import struct
import time

OWASP = [
    ("A01", "Broken access control", "Check permission on the server for every page and record."),
    ("A02", "Security misconfiguration", "No debug output, no default accounts, unused features off."),
    ("A03", "Software supply chain failures", "Only trusted, maintained plugins and libraries."),
    ("A04", "Cryptographic failures", "HTTPS everywhere, passwords hashed, secrets out of code."),
    ("A05", "Injection", "Parameterized queries and escaped output, every time."),
    ("A06", "Insecure design", "Threats thought through before features are built."),
    ("A07", "Authentication failures", "Strong passwords, 2FA, lockout after failed tries."),
    ("A08", "Software and data integrity failures", "Updates from the source, backups checked by hash."),
    ("A09", "Logging and alerting failures", "Activity log on, someone actually reads it."),
    ("A10", "Mishandling exceptional conditions", "Errors fail closed and show the visitor nothing useful."),
]

# 15 steps, grouped the way the checklist groups them.
WP_STEPS = [
    ("Software and updates", "Core, plugins and themes updated this week"),
    ("Software and updates", "Unused plugins and themes deleted, not just deactivated"),
    ("Software and updates", "Everything installed from a trusted source only"),
    ("Logins and users", "Strong unique passwords, 16+ characters, in a password manager"),
    ("Logins and users", "No account named admin"),
    ("Logins and users", "Two-factor authentication on admins and editors"),
    ("Logins and users", "Login attempts limited, lockout after 5 failures"),
    ("Logins and users", "Least-privilege roles, old accounts removed"),
    ("Server and config", "HTTPS everywhere with a valid certificate"),
    ("Server and config", "Built-in file editor disabled"),
    ("Server and config", "XML-RPC disabled if nothing uses it"),
    ("Server and config", "File permissions 755 / 644, wp-config 440"),
    ("Protection and recovery", "Web application firewall in front of the site"),
    ("Protection and recovery", "Automatic off-site backups, restore tested"),
    ("Protection and recovery", "Weekly malware scan, activity log, uptime monitor"),
]

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

ROLE_RANK = {"viewer": 1, "editor": 2, "admin": 3}


def can(role, needed):
    return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(needed, 99)


def password_problems(password, username=""):
    problems = []
    if len(password) < 16:
        problems.append("Use at least 16 characters.")
    if password.lower() == username.lower() and username:
        problems.append("Password cannot be the username.")
    if password.lower() in ("password12345678", "admin12345678901", "letmein123456789"):
        problems.append("That password is on every guessing list.")
    kinds = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if kinds < 3:
        problems.append("Mix letters, numbers and a symbol.")
    return problems


def hash_password(password, salt=None):
    salt = salt or hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:32]
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210_000)
    return salt, digest.hex()


def password_matches(password, salt, expected_hex):
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected_hex)


def lockout_state(failed_count, locked_until, now):
    """Return (is_locked, minutes_left)."""
    if locked_until and locked_until > now:
        return True, max(1, round((locked_until - now) / 60))
    return False, 0


def next_lockout(failed_count, now):
    if failed_count >= MAX_FAILED_LOGINS:
        return now + LOCKOUT_MINUTES * 60
    return None


def totp_code(secret_b32, at=None, digits=6):
    at = time.time() if at is None else at
    key = base64.b32decode(secret_b32.upper())
    counter = struct.pack(">Q", int(at // 30))
    mac = hmac.new(key, counter, hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp_matches(secret_b32, code, at=None):
    at = time.time() if at is None else at
    # One step either side, for clocks that drift a little.
    return any(hmac.compare_digest(totp_code(secret_b32, at + shift), str(code).strip())
               for shift in (-30, 0, 30))


def checklist_score(done_flags):
    total = len(done_flags)
    done = sum(1 for flag in done_flags if flag)
    percent = round(done * 100 / total) if total else 0
    if percent >= 90:
        grade = "Hard to break into"
    elif percent >= 70:
        grade = "Most doors locked"
    elif percent >= 40:
        grade = "Open doors left"
    else:
        grade = "Wide open"
    return {"done": done, "total": total, "percent": percent, "grade": grade}


def start_here(wp_done):
    """The three steps to do today when time is short: updates, 2FA, backups."""
    picks = [(0, "Update everything"), (5, "Turn on two-factor authentication"),
             (13, "Set up off-site backups and test a restore")]
    return [label for index, label in picks if not wp_done[index]]


def vital_grade(name, value):
    limits = {"lcp": (2.5, 4.0), "inp": (200, 500), "cls": (0.1, 0.25)}
    good, poor = limits[name]
    if value <= good:
        return "good"
    if value <= poor:
        return "needs work"
    return "poor"


def vitals_report(before, after):
    rows = []
    labels = {"lcp": "Loads (LCP, seconds)", "inp": "Responds (INP, ms)",
              "cls": "Does not jump (CLS)"}
    for name in ("lcp", "inp", "cls"):
        rows.append({
            "label": labels[name],
            "before": before[name], "after": after[name],
            "before_grade": vital_grade(name, before[name]),
            "after_grade": vital_grade(name, after[name]),
            "moved": after[name] < before[name],
        })
    return rows


def update_gate(backup_done, staging_done, regression_done):
    """Monthly routine: backup, staging, one update, check pages and forms."""
    if not backup_done:
        return "Take a full backup first. Nothing gets updated before that."
    if not staging_done:
        return "Try this update on the staging copy before the live site."
    if not regression_done:
        return "Check the home page and the contact form after this update."
    return ""


VAGUE_WORDS = ("pop", "nice", "better", "modern", "clean", "wow", "off", "boring", "fresh")

SPECIFIC_QUESTIONS = [
    "Does the headline read first, before anything else on the page?",
    "Can a visitor find the phone number or order button without scrolling?",
    "Which one thing would you change if you could only change one?",
    "Is there a site that feels closer to what you have in mind?",
    "What is missing for you to approve this page?",
]


def sharpen_feedback(note):
    """Turn a vague note into a question the client can actually answer."""
    text = note.strip().lower()
    if any(word in text for word in VAGUE_WORDS) and len(text.split()) <= 8:
        return ("That note is too vague to act on. Ask instead: "
                "which part feels off, the headline, the colours, or the layout? "
                "And is there an example that feels closer?")
    if "?" not in note and len(text.split()) <= 3:
        return "Too short to act on. Ask what is working, what feels off, and what is missing."
    return ""


def feedback_priority(note, blocks_sales):
    text = note.lower()
    if blocks_sales or any(w in text for w in ("broken", "error", "cannot", "can't", "down")):
        return 1
    if any(w in text for w in ("price", "phone", "button", "form", "order")):
        return 2
    return 3


def seo_problems(title, description):
    problems = []
    if not 15 <= len(title) <= 60:
        problems.append("SEO title should be 15 to 60 characters.")
    if not 50 <= len(description) <= 160:
        problems.append("Meta description should be 50 to 160 characters.")
    return problems
