import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import logic
import store


class PasswordTests(unittest.TestCase):
    def test_short_password_rejected(self):
        self.assertTrue(logic.password_problems("short1!"))

    def test_strong_password_ok(self):
        self.assertEqual(logic.password_problems("River-Stone-42!Guard", "nadia.ops"), [])

    def test_password_equal_username_rejected(self):
        self.assertTrue(logic.password_problems("nadia.opsnadia.ops", "nadia.ops"))

    def test_hash_roundtrip(self):
        salt, digest = logic.hash_password("River-Stone-42!Guard")
        self.assertTrue(logic.password_matches("River-Stone-42!Guard", salt, digest))
        self.assertFalse(logic.password_matches("River-Stone-42!Wrong", salt, digest))

    def test_weak_user_refused_by_store(self):
        conn = store.init_db(":memory:")
        with self.assertRaises(ValueError):
            store.add_user(conn, "admin", "password12345678", "admin")


class LockoutTests(unittest.TestCase):
    def test_locks_at_five_failures(self):
        now = time.time()
        self.assertIsNone(logic.next_lockout(4, now))
        self.assertGreater(logic.next_lockout(5, now), now)

    def test_lockout_state(self):
        now = 1_000_000.0
        locked, minutes = logic.lockout_state(5, now + 600, now)
        self.assertTrue(locked)
        self.assertEqual(minutes, 10)
        self.assertFalse(logic.lockout_state(5, now - 1, now)[0])


class TotpTests(unittest.TestCase):
    def test_code_matches_itself(self):
        secret = "JBSWY3DPEHPK3PXP"
        code = logic.totp_code(secret, at=1_700_000_000)
        self.assertTrue(logic.totp_matches(secret, code, at=1_700_000_000))

    def test_wrong_code_rejected(self):
        secret = "JBSWY3DPEHPK3PXP"
        self.assertFalse(logic.totp_matches(secret, "000000", at=1_700_000_000))


class RoleTests(unittest.TestCase):
    def test_least_privilege(self):
        self.assertFalse(logic.can("viewer", "editor"))
        self.assertFalse(logic.can("editor", "admin"))
        self.assertTrue(logic.can("admin", "viewer"))


class ChecklistTests(unittest.TestCase):
    def test_owasp_has_ten(self):
        self.assertEqual(len(logic.OWASP), 10)

    def test_wp_has_fifteen(self):
        self.assertEqual(len(logic.WP_STEPS), 15)

    def test_score_grades(self):
        self.assertEqual(logic.checklist_score([True] * 15)["percent"], 100)
        self.assertEqual(logic.checklist_score([False] * 15)["grade"], "Wide open")

    def test_start_here_picks_three(self):
        todo = logic.start_here([False] * 15)
        self.assertEqual(len(todo), 3)
        done = [False] * 15
        done[0] = done[5] = done[13] = True
        self.assertEqual(logic.start_here(done), [])


class VitalsTests(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(logic.vital_grade("lcp", 2.5), "good")
        self.assertEqual(logic.vital_grade("lcp", 4.6), "poor")
        self.assertEqual(logic.vital_grade("inp", 200), "good")
        self.assertEqual(logic.vital_grade("cls", 0.31), "poor")

    def test_report_marks_movement(self):
        rows = logic.vitals_report(
            {"lcp": 4.6, "inp": 420, "cls": 0.31},
            {"lcp": 2.1, "inp": 160, "cls": 0.04})
        self.assertTrue(all(r["moved"] for r in rows))
        self.assertTrue(all(r["after_grade"] == "good" for r in rows))


class UpdateGateTests(unittest.TestCase):
    def test_backup_first(self):
        self.assertIn("backup", logic.update_gate(False, False, False).lower())

    def test_staging_second(self):
        self.assertIn("staging", logic.update_gate(True, False, False).lower())

    def test_regression_third(self):
        self.assertIn("contact form", logic.update_gate(True, True, False))

    def test_clear_when_all_done(self):
        self.assertEqual(logic.update_gate(True, True, True), "")


class FeedbackTests(unittest.TestCase):
    def test_vague_note_sharpened(self):
        self.assertIn("vague", logic.sharpen_feedback("Make it pop"))

    def test_clear_note_left_alone(self):
        note = "Patients cannot find the booking button on the mobile home page"
        self.assertEqual(logic.sharpen_feedback(note), "")

    def test_priority(self):
        self.assertEqual(logic.feedback_priority("booking form is broken", False), 1)
        self.assertEqual(logic.feedback_priority("phone number is old", False), 2)
        self.assertEqual(logic.feedback_priority("maybe a new photo", False), 3)
        self.assertEqual(logic.feedback_priority("anything", True), 1)


class SeoTests(unittest.TestCase):
    def test_lengths(self):
        self.assertTrue(logic.seo_problems("Short", "too short"))
        self.assertEqual(logic.seo_problems(
            "Nile Roasters | Fresh Coffee Beans in Cairo",
            "Small-batch coffee beans roasted in Cairo and delivered across Egypt. "
            "Order online or message us on WhatsApp."), [])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "test.db")
        self.conn = store.init_db(self.db)

    def test_seed_sites_and_users(self):
        self.assertEqual(len(store.list_sites(self.conn)), 3)
        self.assertIsNotNone(store.get_user(self.conn, "nadia.ops"))
        self.assertIsNone(store.get_user(self.conn, "admin"))

    def test_injection_attempt_is_just_text(self):
        evil = "x'; DROP TABLE sites;--"
        store.add_feedback(self.conn, 1, evil, evil, "q?", 3)
        self.assertEqual(len(store.list_sites(self.conn)), 3)
        self.assertEqual(store.site_feedback(self.conn, 1)[-1]["author"], evil)

    def test_check_toggle(self):
        store.set_check(self.conn, 3, "wp", 0, True)
        self.assertTrue(store.check_flags(self.conn, 3, "wp", 15)[0])

    def test_failed_logins_lock_account(self):
        user = store.get_user(self.conn, "sara.view")
        now = time.time()
        for _ in range(5):
            store.record_login_result(self.conn, store.get_user(self.conn, "sara.view"),
                                      False, now)
        user = store.get_user(self.conn, "sara.view")
        self.assertTrue(logic.lockout_state(user["failed"], user["locked_until"], now)[0])

    def test_backup_opens_again(self):
        result = store.make_backup(self.conn, os.path.join(self.tmp, "backups"))
        self.assertTrue(result["restore_ok"])
        self.assertEqual(result["sites"], 3)
        self.assertEqual(len(result["sha256"]), 64)


class WebFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.chdir(os.path.join(os.path.dirname(__file__), ".."))
        import app as webapp
        self.web = webapp
        self.web.conn = store.init_db(os.path.join(self.tmp, "web.db"))
        self.web.sessions.clear()

    def call(self, path, method="GET", data=b"", cookie=""):
        status = {}

        def start_response(code, headers):
            status["code"] = code
            status["headers"] = dict(headers)

        environ = {"PATH_INFO": path, "REQUEST_METHOD": method,
                   "CONTENT_LENGTH": str(len(data)), "HTTP_COOKIE": cookie,
                   "wsgi.input": __import__("io").BytesIO(data)}
        body = b"".join(self.web.app(environ, start_response)).decode()
        return status, body

    def login(self, username="nadia.ops", password="River-Stone-42!Guard"):
        data = f"username={username}&password={password}&code=".encode()
        status, _ = self.call("/login", "POST", data)
        cookie = status["headers"]["Set-Cookie"].split(";")[0]
        return cookie

    def test_dashboard_needs_login(self):
        status, _ = self.call("/")
        self.assertEqual(status["code"], "303 See Other")

    def test_login_and_dashboard(self):
        cookie = self.login()
        status, body = self.call("/", cookie=cookie)
        self.assertEqual(status["code"], "200 OK")
        self.assertIn("Nile Roasters", body)
        self.assertEqual(status["headers"]["X-Frame-Options"], "DENY")

    def test_wrong_password_rejected(self):
        data = b"username=nadia.ops&password=wrong-password-here&code="
        _, body = self.call("/login", "POST", data)
        self.assertIn("Wrong username", body)

    def test_xss_in_feedback_is_escaped(self):
        cookie = self.login()
        session = list(self.web.sessions.values())[0]
        data = (f"csrf={session['csrf']}&site=1&author=Eve"
                f"&note=%3Cscript%3Ealert(1)%3C/script%3E&question=q").encode()
        self.call("/feedback", "POST", data, cookie)
        _, body = self.call("/site/1", cookie=cookie)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_post_without_csrf_blocked(self):
        cookie = self.login()
        status, _ = self.call("/backup", "POST", b"csrf=nope", cookie)
        self.assertEqual(status["code"], "403 Forbidden")

    def test_viewer_cannot_edit_content(self):
        cookie = self.login("sara.view", "Quiet-Window-19!Look")
        session = list(self.web.sessions.values())[0]
        data = (f"csrf={session['csrf']}&site=1&headline=Hacked headline here"
                f"&seo_title=Some Title That Is Long Enough"
                f"&seo_description={'x' * 60}").encode()
        status, _ = self.call("/content", "POST", data, cookie)
        self.assertEqual(status["code"], "403 Forbidden")


if __name__ == "__main__":
    unittest.main()
