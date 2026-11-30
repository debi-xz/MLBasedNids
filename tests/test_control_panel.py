import unittest
import json
from app import create_app
from database.db import init_db
from database.models import UserModel, SystemLogModel
from core.session_manager import ActiveSessionManager

class TestControlPanel(unittest.TestCase):
    def _clean_test_analysts(self):
        analysts = UserModel.get_analysts()
        for a in analysts:
            if a["username"] != "analyst":
                UserModel.delete_analyst_by_username(a["username"])

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()
        init_db()
        ActiveSessionManager.reset()
        self._clean_test_analysts()

    def tearDown(self):
        ActiveSessionManager.reset()
        self._clean_test_analysts()

    def test_status_endpoint(self):
        res = self.client.get("/api/control/status", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "running")
        self.assertEqual(data["max_analysts"], 5)
        self.assertIn("active_sessions", data)

    def test_analyst_management_and_limit(self):
        # 1. Clean existing analysts if any beyond default
        analysts = UserModel.get_analysts()
        for a in analysts:
            if a["username"] != "analyst":
                UserModel.delete_analyst_by_username(a["username"])

        # Default setup has 1 analyst ('analyst')
        count_before = UserModel.count_analysts()
        self.assertEqual(count_before, 1)

        # 2. Add analysts up to 5
        for i in range(2, 6):
            res = self.client.post(
                "/api/control/analysts/add",
                data=json.dumps({"username": f"analyst_test_{i}", "password": "Password123!"}),
                content_type="application/json",
                environ_base={"REMOTE_ADDR": "127.0.0.1"}
            )
            self.assertEqual(res.status_code, 200)

        self.assertEqual(UserModel.count_analysts(), 5)

        # 3. Attempting to add a 6th analyst must fail with 400
        res = self.client.post(
            "/api/control/analysts/add",
            data=json.dumps({"username": "analyst_test_6", "password": "Password123!"}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": "127.0.0.1"}
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Maximum limit of 5", res.get_json()["error"])

        # 4. Remove an analyst
        res = self.client.post(
            "/api/control/analysts/remove",
            data=json.dumps({"username": "analyst_test_2"}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": "127.0.0.1"}
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(UserModel.count_analysts(), 4)

        # Clean up remaining test analysts
        for i in range(3, 6):
            UserModel.delete_analyst_by_username(f"analyst_test_{i}")

    def test_session_termination(self):
        # Register a fake active session
        ActiveSessionManager.register_session(
            user_id=2,
            username="analyst",
            role="analyst",
            client_ip="127.0.0.1",
            user_agent="Mozilla/5.0",
            session_token="test_token_123"
        )
        self.assertEqual(len(ActiveSessionManager.get_all_active_sessions()), 1)

        # Terminate it via control panel
        res = self.client.post(
            "/api/control/terminate-session",
            data=json.dumps({"username": "analyst"}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": "127.0.0.1"}
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(ActiveSessionManager.get_all_active_sessions()), 0)

        # Verify termination reason is 'terminated' and login page displays the admin termination notice
        reason = ActiveSessionManager.get_and_clear_termination_reason("analyst")
        self.assertEqual(reason, "terminated")

        login_res = self.client.get("/login?reason=terminated&u=analyst")
        self.assertIn(b"Session terminated by the admin.", login_res.data)
        self.assertIn(b"30-second security timeout is in effect", login_res.data)

        # Verify login attempt is blocked during the 30-second timeout
        rem = ActiveSessionManager.get_termination_lockout_remaining("analyst")
        self.assertGreater(rem, 0)
        self.assertLessEqual(rem, 30)

        post_res = self.client.post(
            "/login",
            data={"username": "analyst", "password": "Password123!"},
            follow_redirects=True
        )
        self.assertIn(b"Login Prohibited", post_res.data)
        self.assertIn(b"30-second security timeout is in effect", post_res.data)

        # After clearing the lockout, login succeeds
        ActiveSessionManager.clear_termination_lockout("analyst")
        self.assertEqual(ActiveSessionManager.get_termination_lockout_remaining("analyst"), 0)

    def test_audit_logs(self):
        SystemLogModel.log("admin", "admin", "TEST_ACTION", "Testing audit log retrieval", client_ip="127.0.0.1")
        res = self.client.get("/api/control/logs", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        logs = data["logs"]
        self.assertTrue(any(l["action_type"] == "TEST_ACTION" for l in logs))
        self.assertIn("total_count", data)
        self.assertGreaterEqual(data["total_count"], len(logs))

    def test_audit_logs_total_and_csv_export(self):
        # 1. Verify status endpoint reports total_logs
        status_res = self.client.get("/api/control/status", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(status_res.status_code, 200)
        status_data = status_res.get_json()
        self.assertIn("total_logs", status_data)
        self.assertGreater(status_data["total_logs"], 0)

        # 2. Log a known event and test export for 24h, 7d, and all
        SystemLogModel.log("admin", "admin", "EXPORT_TEST", "Audit log export verification", client_ip="127.0.0.1")
        
        # Test CSV attachment download
        csv_res = self.client.get("/api/control/logs/export?timeframe=24h", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(csv_res.status_code, 200)
        self.assertEqual(csv_res.mimetype, "text/csv")
        self.assertIn(b"ID,Timestamp (UTC),Username,Role,Action Type,Description,Client IP", csv_res.data)
        self.assertIn(b"EXPORT_TEST", csv_res.data)

        # Test JSON format export for desktop client
        json_res = self.client.get("/api/control/logs/export?timeframe=7d&format=json", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(json_res.status_code, 200)
        json_data = json_res.get_json()
        self.assertEqual(json_data["status"], "success")
        self.assertEqual(json_data["timeframe"], "7d")
        self.assertIn("csv", json_data)
        self.assertIn("EXPORT_TEST", json_data["csv"])
        self.assertGreater(json_data["count"], 0)

        # Test All Time export
        all_res = self.client.get("/api/control/logs/export?timeframe=all&format=json", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(all_res.status_code, 200)
        all_data = all_res.get_json()
        self.assertIn("csv", all_data)
        self.assertEqual(all_data["timeframe"], "all")

if __name__ == "__main__":
    unittest.main()
