from flask import Blueprint, jsonify, request, session
from scapy.all import conf, get_if_list
from core.packet_sniffer import sniffer_manager
from database.models import IncidentModel, SystemLogModel
from core.mitigation_engine import MitigationEngine
from routes.auth_routes import login_required, role_required

api_bp = Blueprint("api", __name__)

@api_bp.route("/api/stats", methods=["GET"])
@login_required
def get_stats():
    telemetry = sniffer_manager.get_stats()
    db_stats = IncidentModel.get_stats()
    telemetry["db_stats"] = db_stats
    return jsonify(telemetry)

@api_bp.route("/api/preprocessing/stats", methods=["GET"])
@login_required
def get_preprocessing_stats():
    """Feature A (Data Preprocessing & Analysis Module) diagnostics and flow vector inspector endpoint."""
    return jsonify(sniffer_manager.get_preprocessing_stats())

@api_bp.route("/api/sniffer/start", methods=["POST"])
@login_required
@role_required("admin")
def start_sniffer():
    data = request.get_json(silent=True) or {}
    iface = data.get("interface")
    res = sniffer_manager.start_sniffing(iface=iface)
    return jsonify(res)

@api_bp.route("/api/sniffer/stop", methods=["POST"])
@login_required
@role_required("admin")
def stop_sniffer():
    res = sniffer_manager.stop_sniffing()
    return jsonify(res)

@api_bp.route("/api/sniffer/interfaces", methods=["GET"])
@login_required
def get_interfaces():
    interfaces = []
    try:
        if hasattr(conf, "ifaces"):
            for iface_key, iface_obj in conf.ifaces.items():
                interfaces.append({
                    "id": str(iface_key),
                    "name": getattr(iface_obj, "name", str(iface_key)),
                    "ip": getattr(iface_obj, "ip", "N/A"),
                    "mac": getattr(iface_obj, "mac", "N/A")
                })
        else:
            raw_list = get_if_list()
            interfaces = [{"id": str(i), "name": str(i), "ip": "N/A", "mac": "N/A"} for i in raw_list]
    except Exception as e:
        interfaces = [{"id": "default", "name": f"Default Interface ({e})", "ip": "127.0.0.1", "mac": "N/A"}]
        
    return jsonify({"interfaces": interfaces})

@api_bp.route("/api/simulate", methods=["POST"])
@login_required
def simulate_traffic():
    data = request.get_json(silent=True) or {}
    attack_type = data.get("attack_type", "DoS / DDoS")
    count = int(data.get("count", 3))
    
    allowed_types = ["Normal", "DoS / DDoS", "PortScan", "Brute Force", "Web Attack", "Botnet"]
    if attack_type not in allowed_types:
        return jsonify({"error": f"Invalid attack type. Allowed: {allowed_types}"}), 400
        
    result = sniffer_manager.inject_simulated_traffic(attack_type, count)

    # Record system audit log
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    SystemLogModel.log(
        username=session.get("username", "Unknown"),
        role=session.get("role", "analyst"),
        action_type="SIMULATION_TRIGGER",
        description=f"Triggered live traffic simulation: {attack_type} ({count} burst{'s' if count > 1 else ''})",
        client_ip=client_ip
    )

    return jsonify(result)

@api_bp.route("/api/incidents", methods=["GET"])
@login_required
def list_incidents():
    limit = int(request.args.get("limit", 50))
    offset = int(request.args.get("offset", 0))
    status = request.args.get("status")
    severity = request.args.get("severity")
    
    incidents = IncidentModel.get_all(limit=limit, offset=offset, status=status, severity=severity)
    return jsonify({"incidents": incidents})

@api_bp.route("/api/incidents/<int:incident_id>", methods=["GET"])
@login_required
def get_incident_detail(incident_id):
    incident = IncidentModel.get_by_id(incident_id)
    if not incident:
        return jsonify({"error": "Incident not found"}), 404
        
    recommendation = MitigationEngine.get_recommendation(
        incident["predicted_label"],
        incident["src_ip"],
        incident["dst_ip"],
        incident["src_port"],
        incident["dst_port"]
    )
    return jsonify({
        "incident": incident,
        "recommendation": recommendation
    })

@api_bp.route("/api/incidents/<int:incident_id>/status", methods=["POST"])
@login_required
def update_incident_status(incident_id):
    data = request.get_json(silent=True) or {}
    status = data.get("status", "Investigating")
    IncidentModel.update_status(incident_id, status)
    return jsonify({"success": True, "incident_id": incident_id, "status": status})

