from flask import Blueprint, render_template, request, jsonify, session
from database.models import IncidentModel, MitigationModel, SystemLogModel
from core.mitigation_engine import MitigationEngine
from routes.auth_routes import login_required, role_required

mitigation_bp = Blueprint("mitigation", __name__)

@mitigation_bp.route("/mitigation")
@login_required
def mitigation_view():
    incidents = IncidentModel.get_all(limit=100)
    history = MitigationModel.get_all(limit=50)
    rule_matrix = MitigationEngine.RULE_MATRIX
    return render_template(
        "mitigation.html",
        incidents=incidents,
        history=history,
        rule_matrix=rule_matrix,
        user_role=session.get("role", "analyst")
    )

@mitigation_bp.route("/api/mitigate/execute", methods=["POST"])
@login_required
@role_required("admin")
def execute_mitigation_action():
    data = request.get_json(silent=True) or {}
    incident_id = data.get("incident_id")
    action_type = data.get("action_type", "firewall_block")
    platform = data.get("platform", "windows_netsh")
    executed_by = session.get("username", "admin")
    
    if not incident_id:
        return jsonify({"error": "Missing incident_id"}), 400
        
    result = MitigationEngine.execute_mitigation(
        incident_id=incident_id,
        action_type=action_type,
        platform=platform,
        executed_by=executed_by
    )

    if result.get("success"):
        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        SystemLogModel.log(
            username=executed_by,
            role=session.get("role", "admin"),
            action_type="MITIGATION_EXECUTE",
            description=f"Logged recommended mitigation command for Incident #{incident_id} ({action_type}, {platform}). Action ID #{result.get('action_id')}",
            client_ip=client_ip
        )

    return jsonify(result)

@mitigation_bp.route("/api/mitigate/history", methods=["GET"])
@login_required
def get_mitigation_history():
    history = MitigationModel.get_all(limit=100)
    return jsonify({"history": history})

