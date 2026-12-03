import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from time import monotonic
from unittest.mock import patch

from fastapi.testclient import TestClient

from src import auth
from src.app import activities, app


class TeacherAccessTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        path = Path(self.directory.name) / "teachers.json"
        self.credentials_patch = patch.object(auth, "TEACHERS_FILE", path)
        self.credentials_patch.start()
        self.addCleanup(self.credentials_patch.stop)
        salt = "a" * 32
        self.password = "test-only-password"
        path.write_text(json.dumps({
            "teacher": {"salt": salt, "password_hash": auth.password_hash(self.password, salt)}
        }))
        self.original = copy.deepcopy(activities)
        self.addCleanup(self.restore_state)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.signup = "/activities/Chess%20Club/signup?email=new@mergington.edu"
        self.unregister = "/activities/Chess%20Club/unregister?email=new@mergington.edu"

    def restore_state(self):
        activities.clear()
        activities.update(self.original)
        auth.sessions.clear()

    def login(self):
        return self.client.post("/auth/login", json={
            "username": "teacher", "password": self.password
        })

    def test_public_view_cannot_change_registrations(self):
        response = self.client.get("/activities")
        self.assertEqual(response.status_code, 200)
        self.assertIn("participants", response.json()["Chess Club"])
        self.assertEqual(self.client.post(self.signup).status_code, 401)
        self.assertEqual(self.client.delete(self.unregister).status_code, 401)
        self.assertEqual(activities, self.original)

    def test_invalid_credentials_and_forged_session_are_rejected(self):
        for username, password in [("teacher", "wrong"), ("unknown", self.password)]:
            response = self.client.post("/auth/login", json={
                "username": username, "password": password
            })
            self.assertEqual(response.status_code, 401)
            self.assertNotIn("set-cookie", response.headers)
        self.client.cookies.set(auth.SESSION_COOKIE, "forged")
        self.assertEqual(self.client.post(self.signup).status_code, 401)

    def test_teacher_can_register_unregister_and_logout(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=strict", cookie)
        self.assertNotIn(self.password, cookie)
        self.assertEqual(self.client.get("/auth/session").json(), {"username": "teacher"})
        self.assertEqual(self.client.post(self.signup).status_code, 200)
        self.assertIn("new@mergington.edu", activities["Chess Club"]["participants"])
        self.assertEqual(self.client.post(self.signup).status_code, 400)
        self.assertEqual(self.client.delete(self.unregister).status_code, 200)
        self.assertNotIn("new@mergington.edu", activities["Chess Club"]["participants"])
        token = self.client.cookies.get(auth.SESSION_COOKIE)
        self.assertEqual(self.client.post("/auth/logout").status_code, 200)
        self.assertNotIn(token, auth.sessions)
        self.assertEqual(self.client.get("/auth/session").json(), {"username": None})
        self.assertEqual(self.client.post(self.signup).status_code, 401)

    def test_expired_session_cannot_change_registrations(self):
        self.login()
        token = self.client.cookies.get(auth.SESSION_COOKIE)
        auth.sessions[token] = ("teacher", monotonic() - 1)
        self.assertEqual(self.client.delete(self.unregister).status_code, 401)
        self.assertEqual(self.client.get("/auth/session").json(), {"username": None})
        self.assertNotIn(token, auth.sessions)

    def test_cross_origin_requests_are_rejected(self):
        headers = {"Origin": "https://other.example"}
        self.assertEqual(self.client.post("/auth/login", headers=headers, json={
            "username": "teacher", "password": self.password
        }).status_code, 403)
        self.login()
        self.assertEqual(self.client.post(self.signup, headers=headers).status_code, 403)
        self.assertEqual(self.client.delete(self.unregister, headers=headers).status_code, 403)
        self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 403)
        self.assertEqual(activities, self.original)

    def test_missing_or_invalid_credentials_fail_explicitly(self):
        for contents in [None, "not json", '{"teacher": {"salt": "invalid"}}']:
            with self.subTest(contents=contents):
                if contents is None:
                    auth.TEACHERS_FILE.unlink()
                else:
                    auth.TEACHERS_FILE.write_text(contents)
                with self.assertLogs("src.auth", level="ERROR"):
                    self.assertEqual(self.login().status_code, 503)
                self.assertEqual(self.client.get("/activities").status_code, 200)

    def test_https_cookie_and_session_rotation(self):
        with TestClient(app, base_url="https://testserver") as client:
            credentials = {"username": "teacher", "password": self.password}
            response = client.post("/auth/login", json=credentials)
            self.assertIn("Secure", response.headers["set-cookie"])
            old_token = client.cookies.get(auth.SESSION_COOKIE)
            client.post("/auth/login", json=credentials)
            self.assertNotIn(old_token, auth.sessions)
            self.assertNotEqual(old_token, client.cookies.get(auth.SESSION_COOKIE))

    def test_password_assignment_creates_hashed_local_credentials(self):
        auth.TEACHERS_FILE.unlink()
        with patch("sys.argv", ["src.auth", "new-teacher"]), patch(
            "getpass.getpass", return_value=self.password
        ), patch("sys.stdout", new_callable=io.StringIO):
            auth.assign_teacher()
        self.assertNotIn(self.password, auth.TEACHERS_FILE.read_text())
        self.assertEqual(auth.TEACHERS_FILE.stat().st_mode & 0o777, 0o600)
        self.assertTrue(auth.authenticate("new-teacher", self.password))
        self.assertFalse(auth.authenticate("new-teacher", "incorrect"))

    def test_password_assignment_rejects_mismatched_confirmation(self):
        original = auth.TEACHERS_FILE.read_text()
        with patch("sys.argv", ["src.auth", "new-teacher"]), patch(
            "getpass.getpass", side_effect=[self.password, "different-password"]
        ), patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit):
                auth.assign_teacher()
        self.assertEqual(auth.TEACHERS_FILE.read_text(), original)


if __name__ == "__main__":
    unittest.main()
