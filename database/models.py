from database.db import get_db_connection
from werkzeug.security import generate_password_hash, check_password_hash
import json

class UserModel:
    @staticmethod
    def create(username, password, role="analyst"):
        conn = get_db_connection()
        cursor = conn.cursor()
        hashed = generate_password_hash(password)
        try:
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hashed, role)
            )
            conn.commit()
            user_id = cursor.lastrowid
            return user_id
        except Exception:
            return None
        finally:
            conn.close()

    @staticmethod
    def get_by_username(username):
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        return dict(user) if user else None

    @staticmethod
    def get_by_id(user_id):
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        conn.close()
        return dict(user) if user else None

    @staticmethod
    def verify_password(stored_hash, password):
        return check_password_hash(stored_hash, password)

    @staticmethod
    def update_username(user_id, new_username, current_password):
        new_username = new_username.strip()
        if len(new_username) < 3:
            return False, "Username must be at least 3 characters long."

        conn = get_db_connection()
        try:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user:
                return False, "User not found."
            
            if not check_password_hash(user["password_hash"], current_password):
                return False, "Current password is incorrect."
                
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ? AND id != ?", 
                (new_username, user_id)
            ).fetchone()
            if existing:
                return False, f"Username '{new_username}' is already taken."
                
            conn.execute("UPDATE users SET username = ? WHERE id = ?", (new_username, user_id))
            conn.commit()
            return True, "Username updated successfully."
        except Exception as e:
            return False, f"Database error: {str(e)}"
        finally:
            conn.close()

    @staticmethod
    def update_password(user_id, current_password, new_password):
        if len(new_password) < 6:
            return False, "New password must be at least 6 characters long."

        conn = get_db_connection()
        try:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user:
                return False, "User not found."

            if not check_password_hash(user["password_hash"], current_password):
                return False, "Current password is incorrect."

            new_hash = generate_password_hash(new_password)
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
            conn.commit()
            return True, "Password updated successfully."
        except Exception as e:
            return False, f"Database error: {str(e)}"
        finally:
            conn.close()

    @staticmethod
    def get_analysts():
        """Returns list of all analyst accounts."""
        conn = get_db_connection()
        rows = conn.execute("SELECT id, username, role, created_at FROM users WHERE role = 'analyst' ORDER BY id ASC").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def count_analysts():
        """Returns total count of analyst accounts."""
        conn = get_db_connection()
        count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'analyst'").fetchone()[0]
        conn.close()
        return count

    @staticmethod
    def delete_analyst_by_id(user_id):
        """Deletes an analyst account by id."""
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            user = cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user or user["role"] != "analyst":
                return False, "Target user is not an analyst."
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            return True, user["username"]
        finally:
            conn.close()

    @staticmethod
    def delete_analyst_by_username(username):
        """Deletes an analyst account by username."""
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            user = cursor.execute("SELECT id, username, role FROM users WHERE username = ?", (username,)).fetchone()
            if not user or user["role"] != "analyst":
                return False, "Target user is not an analyst."
            cursor.execute("DELETE FROM users WHERE id = ?", (user["id"],))
            conn.commit()
            return True, user["username"]
        finally:
            conn.close()


class IncidentModel:
    @staticmethod
    def create(src_ip, dst_ip, src_port, dst_port, protocol, predicted_label, is_malicious, confidence, severity, flow_summary=None):
        conn = get_db_connection()
        cursor = conn.cursor()
        summary_str = json.dumps(flow_summary) if flow_summary else "{}"
        cursor.execute("""
            INSERT INTO incident_logs 
            (src_ip, dst_ip, src_port, dst_port, protocol, predicted_label, is_malicious, confidence, severity, flow_summary)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (src_ip, dst_ip, src_port, dst_port, protocol, predicted_label, 1 if is_malicious else 0, confidence, severity, summary_str))
        conn.commit()
        log_id = cursor.lastrowid
        conn.close()
        return log_id

    @staticmethod
    def get_all(limit=100, offset=0, status=None, severity=None):
        conn = get_db_connection()
        query = "SELECT * FROM incident_logs WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(query, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_by_id(incident_id):
        conn = get_db_connection()
        row = conn.execute("SELECT * FROM incident_logs WHERE id = ?", (incident_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def update_status(incident_id, status, mitigation_applied=None):
        conn = get_db_connection()
        cursor = conn.cursor()
        if mitigation_applied:
            cursor.execute(
                "UPDATE incident_logs SET status = ?, mitigation_applied = ? WHERE id = ?",
                (status, mitigation_applied, incident_id)
            )
        else:
            cursor.execute("UPDATE incident_logs SET status = ? WHERE id = ?", (status, incident_id))
        conn.commit()
        conn.close()

    @staticmethod
    def get_stats():
        conn = get_db_connection()
        total_incidents = conn.execute("SELECT COUNT(*) FROM incident_logs").fetchone()[0]
        active_incidents = conn.execute("SELECT COUNT(*) FROM incident_logs WHERE status = 'Active'").fetchone()[0]
        mitigated_incidents = conn.execute("SELECT COUNT(*) FROM incident_logs WHERE status = 'Mitigated'").fetchone()[0]
        
        # Categorical counts
        categories = conn.execute("""
            SELECT predicted_label, COUNT(*) as cnt 
            FROM incident_logs 
            GROUP BY predicted_label 
            ORDER BY cnt DESC
        """).fetchall()
        
        # Severity breakdown
        severities = conn.execute("""
            SELECT severity, COUNT(*) as cnt 
            FROM incident_logs 
            GROUP BY severity
        """).fetchall()
        
        conn.close()
        return {
            "total_incidents": total_incidents,
            "active_incidents": active_incidents,
            "mitigated_incidents": mitigated_incidents,
            "categories": [dict(c) for c in categories],
            "severities": [dict(s) for s in severities]
        }


class MitigationModel:
    @staticmethod
    def create(incident_id, action_type, target, command_syntax, executed_by, status="Executed"):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO mitigation_actions (incident_id, action_type, target, command_syntax, executed_by, status)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (incident_id, action_type, target, command_syntax, executed_by, status))
        conn.commit()
        action_id = cursor.lastrowid
        conn.close()
        return action_id

    @staticmethod
    def get_all(limit=50):
        conn = get_db_connection()
        rows = conn.execute("""
            SELECT m.*, i.predicted_label, i.src_ip, i.severity 
            FROM mitigation_actions m
            LEFT JOIN incident_logs i ON m.incident_id = i.id
            ORDER BY m.id DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]


class ISO25010Model:
    @staticmethod
    def create(evaluator_name, evaluator_role, functional_suitability, performance_efficiency,
               compatibility, interaction_capability, reliability, security, maintainability,
               flexibility, safety, comments=""):
        conn = get_db_connection()
        cursor = conn.cursor()
        scores = [
            functional_suitability, performance_efficiency, compatibility,
            interaction_capability, reliability, security, maintainability,
            flexibility, safety
        ]
        overall = sum(scores) / len(scores)
        cursor.execute("""
            INSERT INTO iso25010_evaluations 
            (evaluator_name, evaluator_role, functional_suitability, performance_efficiency,
             compatibility, interaction_capability, reliability, security, maintainability,
             flexibility, safety, overall_score, feedback_comments)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (evaluator_name, evaluator_role, functional_suitability, performance_efficiency,
              compatibility, interaction_capability, reliability, security, maintainability,
              flexibility, safety, overall, comments))
        conn.commit()
        eval_id = cursor.lastrowid
        conn.close()
        return eval_id

    @staticmethod
    def get_summary():
        conn = get_db_connection()
        reviews = conn.execute("SELECT * FROM iso25010_evaluations ORDER BY id DESC").fetchall()
        reviews_list = [dict(r) for r in reviews]
        
        if not reviews_list:
            conn.close()
            return None
            
        avg_scores = {
            "functional_suitability": round(sum(r["functional_suitability"] for r in reviews_list) / len(reviews_list), 2),
            "performance_efficiency": round(sum(r["performance_efficiency"] for r in reviews_list) / len(reviews_list), 2),
            "compatibility": round(sum(r["compatibility"] for r in reviews_list) / len(reviews_list), 2),
            "interaction_capability": round(sum(r["interaction_capability"] for r in reviews_list) / len(reviews_list), 2),
            "reliability": round(sum(r["reliability"] for r in reviews_list) / len(reviews_list), 2),
            "security": round(sum(r["security"] for r in reviews_list) / len(reviews_list), 2),
            "maintainability": round(sum(r["maintainability"] for r in reviews_list) / len(reviews_list), 2),
            "flexibility": round(sum(r["flexibility"] for r in reviews_list) / len(reviews_list), 2),
            "safety": round(sum(r["safety"] for r in reviews_list) / len(reviews_list), 2),
        }
        avg_overall = round(sum(r["overall_score"] for r in reviews_list) / len(reviews_list), 2)
        
        conn.close()
        return {
            "reviews": reviews_list,
            "averages": avg_scores,
            "overall_average": avg_overall,
            "total_evaluators": len(reviews_list)
        }

class SystemLogModel:
    @staticmethod
    def log(username, role, action_type, description, client_ip=None):
        """
        Records an audit action to system_logs.
        Action types: 'AUTH_LOGIN', 'AUTH_LOGOUT', 'MITIGATION_EXECUTE', 
                      'SIMULATION_TRIGGER', 'CREDENTIAL_UPDATE', 'USER_MANAGEMENT', 'SESSION_TERMINATE'
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO system_logs (username, role, action_type, description, client_ip) VALUES (?, ?, ?, ?, ?)",
                (username or "System", role or "System", action_type, description, client_ip or "127.0.0.1")
            )
            conn.commit()
            return cursor.lastrowid
        except Exception as e:
            print(f"[!] Warning: Failed to record system log: {e}")
            return None
        finally:
            conn.close()

    @staticmethod
    def get_recent(limit=100, action_type=None, username=None):
        """Returns recent system audit events."""
        conn = get_db_connection()
        query = "SELECT * FROM system_logs WHERE 1=1"
        params = []
        if action_type and action_type != "ALL ACTIONS":
            query += " AND action_type = ?"
            params.append(action_type)
        if username:
            query += " AND username = ?"
            params.append(username)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(query, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def count_total(action_type=None, username=None):
        """Returns the total number of system audit events in the database."""
        conn = get_db_connection()
        try:
            query = "SELECT COUNT(*) FROM system_logs WHERE 1=1"
            params = []
            if action_type and action_type != "ALL ACTIONS":
                query += " AND action_type = ?"
                params.append(action_type)
            if username:
                query += " AND username = ?"
                params.append(username)
            count = conn.execute(query, params).fetchone()[0]
            return count
        except Exception as e:
            print(f"[!] Warning: Failed to count system logs: {e}")
            return 0
        finally:
            conn.close()

    @staticmethod
    def get_logs_by_timeframe(timeframe="all", action_type=None):
        """
        Retrieves system audit events filtered by timeframe.
        timeframe options: '24h' (last 24 hours), '7d' (last week), or 'all' (whole time logs).
        """
        conn = get_db_connection()
        try:
            query = "SELECT * FROM system_logs WHERE 1=1"
            params = []
            if timeframe == "24h":
                query += " AND datetime(timestamp) >= datetime('now', '-24 hours')"
            elif timeframe == "7d":
                query += " AND datetime(timestamp) >= datetime('now', '-7 days')"
            
            if action_type and action_type != "ALL ACTIONS":
                query += " AND action_type = ?"
                params.append(action_type)

            query += " ORDER BY id DESC"
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            print(f"[!] Warning: Failed to fetch system logs by timeframe: {e}")
            return []
        finally:
            conn.close()

    @staticmethod
    def export_to_csv_string(timeframe="all", action_type=None):
        """Generates RFC 4180 compliant CSV string of system audit logs."""
        import csv
        import io
        logs = SystemLogModel.get_logs_by_timeframe(timeframe=timeframe, action_type=action_type)
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(["ID", "Timestamp (UTC)", "Username", "Role", "Action Type", "Description", "Client IP"])
        for l in logs:
            writer.writerow([
                l.get("id", ""),
                l.get("timestamp", ""),
                l.get("username", ""),
                l.get("role", ""),
                l.get("action_type", ""),
                l.get("description", ""),
                l.get("client_ip", "")
            ])
        return output.getvalue()

