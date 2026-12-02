import unittest
from app import create_app
from database.seed_data import seed_database
from core.session_manager import ActiveSessionManager

class TestApiRoutes(unittest.TestCase):
    def setUp(self):
        ActiveSessionManager.reset()
        seed_database()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        ActiveSessionManager.reset()

    def test_unauthorized_access(self):
        # Accessing dashboard without session redirects to login
        res = self.client.get("/dashboard")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers["Location"])

    def test_login_and_stats(self):
        # Log in with admin
        login_res = self.client.post("/login", data={
            "username": "admin",
            "password": "admin123"
        }, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)

        # Query stats API
        stats_res = self.client.get("/api/stats")
        self.assertEqual(stats_res.status_code, 200)
        data = stats_res.get_json()
        self.assertIn("total_packets", data)
        self.assertIn("attack_distribution", data)

    def test_traffic_simulation_api(self):
        # Log in
        self.client.post("/login", data={"username": "admin", "password": "admin123"})
        
        sim_res = self.client.post("/api/simulate", json={
            "attack_type": "PortScan",
            "count": 1
        })
        self.assertEqual(sim_res.status_code, 200)
        data = sim_res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["injected_type"], "PortScan")

    def test_feature_a_preprocessing_stats_and_vector_inspector(self):
        self.client.post("/login", data={"username": "admin", "password": "admin123"})

        # Trigger a held-out CNS2022 replay so at least one flow vector is populated
        self.client.post("/api/simulate", json={"attack_type": "DoS / DDoS", "count": 1})

        prep_res = self.client.get("/api/preprocessing/stats")
        self.assertEqual(prep_res.status_code, 200)
        prep = prep_res.get_json()
        self.assertEqual(prep["feature_count"], 25)
        self.assertEqual(len(prep["feature_columns"]), 25)
        self.assertTrue(prep["scaler_loaded"])
        self.assertIn("protocol_distribution", prep)
        self.assertIn("db_write_queue", prep)
        self.assertGreaterEqual(len(prep["recent_inspected_flows"]), 1)

        latest = prep["recent_inspected_flows"][-1]
        self.assertEqual(len(latest["raw_features"]), 25)
        self.assertEqual(len(latest["scaled_features"]), 25)

        # Verify /traffic page renders Feature A inspector shell
        traffic_page = self.client.get("/traffic")
        self.assertEqual(traffic_page.status_code, 200)
        self.assertIn(b"feature-vector-tbody", traffic_page.data)

    def test_feature_d_dashboard_live_kpis_and_filters(self):
        self.client.post("/login", data={"username": "admin", "password": "admin123"})
        self.client.post("/api/simulate", json={"attack_type": "DoS / DDoS", "count": 1})

        stats_res = self.client.get("/api/stats")
        self.assertEqual(stats_res.status_code, 200)
        stats = stats_res.get_json()
        self.assertEqual(stats["feature_count"], 25)
        self.assertIsNotNone(stats["avg_latency_ms"])
        self.assertGreater(stats["avg_latency_ms"], 0.0)
        self.assertGreaterEqual(stats["critical_alerts_count"], 1)
        self.assertIn("severity_distribution", stats)

        # Verify /dashboard page renders Feature D filters and severity chart
        dash_page = self.client.get("/dashboard")
        self.assertEqual(dash_page.status_code, 200)
        self.assertIn(b"alert-filter-severity", dash_page.data)
        self.assertIn(b"severityChart", dash_page.data)

    def test_single_session_blocks_other_devices(self):
        # 1. Device 1 (192.168.1.100) logs in as admin
        client1 = self.app.test_client()
        login_admin1 = client1.post("/login", data={"username": "admin", "password": "admin123"},
                                    environ_base={"REMOTE_ADDR": "192.168.1.100"}, follow_redirects=True)
        self.assertEqual(login_admin1.status_code, 200)

        # 2. Device 2 (192.168.1.200) logs in as analyst at the SAME time -> SUCCEEDS!
        client2 = self.app.test_client()
        login_analyst1 = client2.post("/login", data={"username": "analyst", "password": "analyst123"},
                                      environ_base={"REMOTE_ADDR": "192.168.1.200"}, follow_redirects=True)
        self.assertEqual(login_analyst1.status_code, 200)

        # 3. Device 3 (192.168.1.300) attempts to log in as admin while Device 1 is active -> BLOCKED!
        client3 = self.app.test_client()
        blocked_admin = client3.post("/login", data={"username": "admin", "password": "admin123"},
                                     environ_base={"REMOTE_ADDR": "192.168.1.300"})
        self.assertIn(b"Login Blocked", blocked_admin.data)
        self.assertIn(b"already active on another device", blocked_admin.data)

        # 4. Device 3 attempts to log in as analyst while Device 2 is active -> BLOCKED!
        blocked_analyst = client3.post("/login", data={"username": "analyst", "password": "analyst123"},
                                       environ_base={"REMOTE_ADDR": "192.168.1.300"})
        self.assertIn(b"Login Blocked", blocked_analyst.data)

        # 5. Device 1 logs out and logs in again on the SAME device -> SUCCEEDS!
        client1.get("/logout", environ_base={"REMOTE_ADDR": "192.168.1.100"})
        relogin_same_device = client1.post("/login", data={"username": "admin", "password": "admin123"},
                                           environ_base={"REMOTE_ADDR": "192.168.1.100"}, follow_redirects=True)
        self.assertEqual(relogin_same_device.status_code, 200)

        # 6. Device 1 logs out -> Device 3 can now log in as admin -> SUCCEEDS!
        client1.get("/logout", environ_base={"REMOTE_ADDR": "192.168.1.100"})
        login_admin3 = client3.post("/login", data={"username": "admin", "password": "admin123"},
                                    environ_base={"REMOTE_ADDR": "192.168.1.300"}, follow_redirects=True)
        self.assertEqual(login_admin3.status_code, 200)

if __name__ == "__main__":
    unittest.main()

