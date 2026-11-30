import os
import sys

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

import json
from database.db import init_db
from database.models import UserModel, SystemLogModel
from core.session_manager import ActiveSessionManager

init_db()

def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No command specified"}))
        return

    cmd = sys.argv[1].lower()
    
    if cmd == "list-analysts":
        analysts = UserModel.get_analysts()
        clean = [{
            "id": a["id"], 
            "username": a["username"], 
            "created_at": a.get("created_at")
        } for a in analysts]
        print(json.dumps({"status": "success", "analysts": clean, "count": len(clean), "max": 5}))

    elif cmd == "add-analyst":
        if len(sys.argv) < 4:
            print(json.dumps({"error": "Usage: add-analyst <username> <password>"}))
            return
        username = sys.argv[2].strip()
        password = sys.argv[3].strip()
        if UserModel.count_analysts() >= 5:
            print(json.dumps({"error": "Maximum limit of 5 analyst accounts reached."}))
            return
        if UserModel.get_by_username(username):
            print(json.dumps({"error": f"User '{username}' already exists."}))
            return
        if len(password) < 6:
            print(json.dumps({"error": "Password must be at least 6 characters."}))
            return
        new_id = UserModel.create(username, password, "analyst")
        SystemLogModel.log("admin", "admin", "ANALYST_CREATE", f"Created analyst '{username}' via Desktop Control Panel (Direct CLI)")
        print(json.dumps({"status": "success", "message": f"Analyst '{username}' created successfully.", "user_id": new_id}))

    elif cmd == "remove-analyst":
        if len(sys.argv) < 3:
            print(json.dumps({"error": "Usage: remove-analyst <username>"}))
            return
        username = sys.argv[2].strip()
        if username.lower() == "admin":
            print(json.dumps({"error": "Cannot delete administrator account."}))
            return
        success, res = UserModel.delete_analyst_by_username(username)
        if success:
            SystemLogModel.log("admin", "admin", "ANALYST_DELETE", f"Deleted analyst '{username}' via Desktop Control Panel (Direct CLI)")
            print(json.dumps({"status": "success", "message": f"Analyst '{username}' removed."}))
        else:
            print(json.dumps({"error": res}))

    elif cmd == "get-logs":
        limit = int(sys.argv[2]) if len(sys.argv) > 2 else 50
        action_type = sys.argv[3].strip() if len(sys.argv) > 3 and sys.argv[3].strip() != "ALL ACTIONS" else None
        logs = SystemLogModel.get_recent(limit=limit, action_type=action_type)
        total = SystemLogModel.count_total(action_type=action_type)
        print(json.dumps({"status": "success", "logs": logs, "count": len(logs), "total_count": total}))

    elif cmd == "export-logs":
        timeframe = sys.argv[2].lower() if len(sys.argv) > 2 else "all"
        action_type = sys.argv[3].strip() if len(sys.argv) > 3 and sys.argv[3].strip() != "ALL ACTIONS" else None
        csv_data = SystemLogModel.export_to_csv_string(timeframe=timeframe, action_type=action_type)
        logs = SystemLogModel.get_logs_by_timeframe(timeframe=timeframe, action_type=action_type)
        print(json.dumps({
            "status": "success",
            "timeframe": timeframe,
            "count": len(logs),
            "csv": csv_data
        }))

    elif cmd == "count-logs":
        total = SystemLogModel.count_total()
        print(json.dumps({"status": "success", "total_count": total}))

    else:
        print(json.dumps({"error": f"Unknown command: {cmd}"}))

if __name__ == "__main__":
    main()
