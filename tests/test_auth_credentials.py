import unittest
from app import create_app
from database.seed_data import seed_database
from database.models import UserModel
from core.session_manager import ActiveSessionManager

class TestCredentialManagement(unittest.TestCase):
    def _reset_users(self):
        from werkzeug.security import generate_password_hash
        from database.db import get_db_connection
        conn = get_db_connection()
        conn.execute("DELETE FROM users WHERE username NOT IN ('admin', 'analyst', 'superadmin', 'senior_analyst')")
        conn.execute("UPDATE users SET username = 'admin', password_hash = ? WHERE role = 'admin' OR username IN ('admin', 'superadmin')", (generate_password_hash("admin123"),))
        conn.execute("UPDATE users SET username = 'analyst', password_hash = ? WHERE role = 'analyst' OR username IN ('analyst', 'senior_analyst')", (generate_password_hash("analyst123"),))
        conn.commit()
        conn.close()

    def setUp(self):
        ActiveSessionManager.reset()
        seed_database()
        self._reset_users()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        ActiveSessionManager.reset()
        self._reset_users()

    def test_admin_change_username_and_password(self):
        # 1. Log in as admin
        login_res = self.client.post("/login", data={"username": "admin", "password": "admin123"}, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)

        # 2. Try changing username with incorrect password -> should fail
        fail_res = self.client.post("/api/user/change-username", json={
            "new_username": "superadmin",
            "current_password": "wrongpassword"
        })
        self.assertEqual(fail_res.status_code, 400)
        self.assertFalse(fail_res.get_json()["success"])

        # 3. Change username with correct password -> should succeed
        success_user_res = self.client.post("/api/user/change-username", json={
            "new_username": "superadmin",
            "current_password": "admin123"
        })
        self.assertEqual(success_user_res.status_code, 200)
        self.assertTrue(success_user_res.get_json()["success"])

        # 4. Change password -> should succeed
        success_pwd_res = self.client.post("/api/user/change-password", json={
            "current_password": "admin123",
            "new_password": "newadminpass2026",
            "confirm_password": "newadminpass2026"
        })
        self.assertEqual(success_pwd_res.status_code, 200)
        self.assertTrue(success_pwd_res.get_json()["success"])

        # 5. Log out
        self.client.get("/logout")

        # 6. Verify old credentials no longer work
        old_login = self.client.post("/login", data={"username": "admin", "password": "admin123"})
        self.assertIn(b"Invalid username or password", old_login.data)

        # 7. Verify new credentials work
        new_login = self.client.post("/login", data={"username": "superadmin", "password": "newadminpass2026"}, follow_redirects=True)
        self.assertEqual(new_login.status_code, 200)

    def test_analyst_change_username_and_password(self):
        # 1. Log in as analyst
        login_res = self.client.post("/login", data={"username": "analyst", "password": "analyst123"}, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)

        # 2. Access profile page
        profile_page = self.client.get("/profile")
        self.assertEqual(profile_page.status_code, 200)
        self.assertIn(b"Account Profile Information", profile_page.data)

        # 3. Change username via form endpoint
        form_user_res = self.client.post("/profile/change-username", data={
            "new_username": "senior_analyst",
            "current_password": "analyst123"
        }, follow_redirects=True)
        self.assertEqual(form_user_res.status_code, 200)
        self.assertIn(b"Username updated successfully", form_user_res.data)

        # 4. Change password via form endpoint
        form_pwd_res = self.client.post("/profile/change-password", data={
            "current_password": "analyst123",
            "new_password": "newanalystpass2026",
            "confirm_password": "newanalystpass2026"
        }, follow_redirects=True)
        self.assertEqual(form_pwd_res.status_code, 200)
        self.assertIn(b"Password updated successfully", form_pwd_res.data)

        # 5. Log out
        self.client.get("/logout")

        # 6. Verify login with new username and password
        new_login = self.client.post("/login", data={"username": "senior_analyst", "password": "newanalystpass2026"}, follow_redirects=True)
        self.assertEqual(new_login.status_code, 200)

if __name__ == "__main__":
    unittest.main()

