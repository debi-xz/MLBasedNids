from flask import Blueprint, request, jsonify, Response
from config import Config
from database.models import UserModel, SystemLogModel
from core.session_manager import ActiveSessionManager

control_bp = Blueprint("control", __name__, url_prefix="/api/control")

def is_local_request():
    """Restricts control panel API calls to local machine or loopback."""
    remote_ip = request.remote_addr
    # On Windows / localhost environments, accept loopback addresses
    return remote_ip in ("127.0.0.1", "::1", "localhost", "testclient") or (remote_ip and remote_ip.startswith("127."))

@control_bp.before_request
def restrict_to_local():
    if not is_local_request():
        return jsonify({"error": "Access denied. Control panel API is restricted to localhost."}), 403

import socket

def get_server_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

@control_bp.route("/status", methods=["GET"])
def server_status():
    """Returns local server health, active login sessions, analyst count, and total audit logs count."""
    sessions = ActiveSessionManager.get_all_active_sessions()
    analyst_count = UserModel.count_analysts()
    server_ip = get_server_lan_ip()
    total_logs = SystemLogModel.count_total()
    return jsonify({
        "status": "running",
        "server_instance_id": Config.SERVER_INSTANCE_ID,
        "port": 5000,
        "server_ip": server_ip,
        "active_sessions": sessions,
        "analyst_count": analyst_count,
        "max_analysts": 5,
        "total_logs": total_logs
    })

@control_bp.route("/terminate-session", methods=["POST"])
def terminate_session():
    """Forcibly terminates an active login session by username or all sessions."""
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    terminate_all = data.get("all", False)

    if terminate_all:
        sessions = ActiveSessionManager.get_all_active_sessions()
        count = len(sessions)
        ActiveSessionManager.terminate_all_sessions()
        SystemLogModel.log(
            "admin",
            "admin",
            "SESSION_TERMINATE",
            f"All active user sessions forcibly terminated ({count} session(s)) via Desktop Control Panel",
            client_ip=request.remote_addr
        )
        return jsonify({"status": "success", "message": f"All {count} active session(s) terminated."})

    if not username:
        return jsonify({"error": "Username is required to terminate session."}), 400

    success = ActiveSessionManager.terminate_session(username)
    if success:
        SystemLogModel.log(
            "admin",
            "admin",
            "SESSION_TERMINATE",
            f"Active session for user '{username}' terminated via Desktop Control Panel",
            client_ip=request.remote_addr
        )
        return jsonify({"status": "success", "message": f"Active session for '{username}' has been terminated."})
    else:
        return jsonify({"error": f"No active session found for user '{username}'."}), 404

@control_bp.route("/analysts", methods=["GET"])
def list_analysts():
    """Returns list of analyst accounts (max 5) and current count."""
    analysts = UserModel.get_analysts()
    clean_analysts = []
    for a in analysts:
        clean_analysts.append({
            "id": a["id"],
            "username": a["username"],
            "role": a["role"],
            "created_at": a.get("created_at")
        })
    return jsonify({
        "status": "success",
        "analysts": clean_analysts,
        "count": len(clean_analysts),
        "max": 5
    })

@control_bp.route("/analysts/add", methods=["POST"])
def add_analyst():
    """Creates a new analyst account if the total does not exceed 5."""
    current_count = UserModel.count_analysts()
    if current_count >= 5:
        return jsonify({
            "error": "Maximum limit of 5 analyst accounts reached. Please delete an analyst account before adding a new one."
        }), 400

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()

    if not username or not password:
        return jsonify({"error": "Username and password cannot be empty."}), 400

    if len(username) < 3 or len(username) > 30:
        return jsonify({"error": "Username must be between 3 and 30 characters."}), 400

    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    existing = UserModel.get_by_username(username)
    if existing:
        return jsonify({"error": f"User '{username}' already exists."}), 400

    new_id = UserModel.create(username, password, "analyst")
    if new_id:
        SystemLogModel.log(
            "admin",
            "admin",
            "ANALYST_CREATE",
            f"Created new analyst account '{username}' (ID: {new_id}) via Desktop Control Panel",
            client_ip=request.remote_addr
        )
        return jsonify({
            "status": "success",
            "message": f"Analyst account '{username}' created successfully.",
            "user_id": new_id,
            "analyst_count": current_count + 1,
            "max": 5
        })
    else:
        return jsonify({"error": "Failed to create analyst account in database."}), 500

@control_bp.route("/analysts/remove", methods=["POST"])
def remove_analyst():
    """Deletes an analyst account and clears their active session if logged in."""
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    user_id = data.get("id")

    if not username and not user_id:
        return jsonify({"error": "Username or ID is required to remove an analyst."}), 400

    if username:
        if username.lower() == "admin":
            return jsonify({"error": "Administrator account cannot be deleted."}), 400
        
        ActiveSessionManager.terminate_session(username)
        success, res = UserModel.delete_analyst_by_username(username)
    else:
        user = UserModel.get_by_id(user_id)
        if user:
            if user["role"] != "analyst":
                return jsonify({"error": "Administrator account cannot be deleted."}), 400
            ActiveSessionManager.terminate_session(user["username"])
        success, res = UserModel.delete_analyst_by_id(user_id)

    if success:
        deleted_name = res
        SystemLogModel.log(
            "admin",
            "admin",
            "ANALYST_DELETE",
            f"Deleted analyst account '{deleted_name}' via Desktop Control Panel",
            client_ip=request.remote_addr
        )
        return jsonify({
            "status": "success",
            "message": f"Analyst '{deleted_name}' successfully deleted.",
            "analyst_count": UserModel.count_analysts(),
            "max": 5
        })
    else:
        return jsonify({"error": res}), 400

@control_bp.route("/logs", methods=["GET"])
def audit_logs():
    """Returns recent system audit events and total database count."""
    limit = request.args.get("limit", default=100, type=int)
    action_type = request.args.get("action_type")
    logs = SystemLogModel.get_recent(limit=min(limit, 500), action_type=action_type)
    total_count = SystemLogModel.count_total(action_type=action_type)
    return jsonify({
        "status": "success",
        "logs": logs,
        "count": len(logs),
        "total_count": total_count
    })

@control_bp.route("/logs/export", methods=["GET"])
def export_logs():
    """Exports audit logs to CSV filtered by timeframe ('24h', '7d', 'all')."""
    timeframe = request.args.get("timeframe", "all").lower()
    action_type = request.args.get("action_type")
    format_type = request.args.get("format", "csv").lower()

    if timeframe not in ("24h", "7d", "all"):
        timeframe = "all"

    csv_data = SystemLogModel.export_to_csv_string(timeframe=timeframe, action_type=action_type)
    logs = SystemLogModel.get_logs_by_timeframe(timeframe=timeframe, action_type=action_type)

    if format_type == "json":
        return jsonify({
            "status": "success",
            "timeframe": timeframe,
            "count": len(logs),
            "csv": csv_data
        })

    filename = f"system_audit_logs_{timeframe}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )
