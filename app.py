import os
import time
from flask import Flask, render_template, redirect, url_for, session, request, jsonify
from config import Config
from database.seed_data import seed_database
from core.ml_engine import MLEngine
from core.dataset_loader import ensure_datasets_exist
from core.session_manager import ActiveSessionManager
from routes.auth_routes import auth_bp, login_required
from routes.api_routes import api_bp
from routes.mitigation_routes import mitigation_bp
from routes.evaluation_routes import evaluation_bp
from routes.control_panel_routes import control_bp

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(mitigation_bp)
    app.register_blueprint(evaluation_bp)
    app.register_blueprint(control_bp)

    @app.before_request
    def check_session_timeout():
        # Exempt static assets and login/logout endpoints
        if request.endpoint in ["static", "auth.login", "auth.logout"]:
            return

        if "user_id" in session:
            # 1. Server restart invalidation check:
            # If server stopped/restarted, the instance ID will mismatch, clearing session immediately.
            stored_instance = session.get("server_instance_id")
            if stored_instance != Config.SERVER_INSTANCE_ID:
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify({"error": "server_restarted", "redirect": url_for("auth.login", reason="restarted")}), 401
                return redirect(url_for("auth.login", reason="restarted"))

            # 2. Per-user single active device / session validation check:
            # Enforces that an account cannot be active across multiple devices simultaneously.
            username = session.get("username")
            session_token = session.get("session_token")
            if not ActiveSessionManager.validate_session(username, session_token):
                reason = ActiveSessionManager.get_and_clear_termination_reason(username, session_token)
                session.clear()
                err_code = "session_terminated" if reason == "terminated" else "session_superseded"
                redirect_url = url_for("auth.login", reason=reason, u=username)
                if request.path.startswith("/api/"):
                    return jsonify({"error": err_code, "redirect": redirect_url}), 401
                return redirect(redirect_url)

            # 3. Refresh heartbeat activity for this user's active session
            ActiveSessionManager.update_activity(username, session_token)

    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("auth.login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_template(
            "dashboard.html",
            username=session.get("username", "Analyst"),
            user_role=session.get("role", "analyst")
        )

    @app.route("/traffic")
    @login_required
    def traffic_monitor():
        return render_template(
            "traffic_monitor.html",
            username=session.get("username", "Analyst"),
            user_role=session.get("role", "analyst")
        )

    return app

# Initialize DB & Model on import or startup
try:
    seed_database()
    ensure_datasets_exist()
    ml = MLEngine()
    if ml.binary_model is None:
        ml.train_models()
except Exception as e:
    print(f"[!] Initialization note: {e}")

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[*] Starting ML-Based NIDS Server on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)

