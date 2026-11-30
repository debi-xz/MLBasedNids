import time
import secrets
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from functools import wraps
from config import Config
from database.models import UserModel, SystemLogModel
from core.session_manager import ActiveSessionManager

auth_bp = Blueprint("auth", __name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized. Please log in."}), 401
            return redirect(url_for("auth.login", next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def role_required(required_role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("auth.login"))
            user_role = session.get("role", "analyst")
            if required_role == "admin" and user_role != "admin":
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Forbidden. Admin privileges required."}), 403
                flash("Admin privilege is required to access that resource.", "warning")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        # Check if the session is still valid in ActiveSessionManager
        if ActiveSessionManager.validate_session(session.get("username"), session.get("session_token")):
            return redirect(url_for("dashboard"))
        else:
            session.clear()
        
    error = None
    notice = None
    reason = request.args.get("reason")
    u_param = request.args.get("u", "").strip()

    if reason == "restarted":
        notice = "Local hosting was stopped or restarted. Please sign in again to continue."
    elif reason == "terminated":
        rem = ActiveSessionManager.get_termination_lockout_remaining(u_param) if u_param else 0
        if rem > 0:
            notice = f"Session terminated by the admin. A 30-second security timeout is in effect — please wait {rem} second(s) before logging in again."
        else:
            notice = "Session terminated by the admin. A 30-second security timeout has been placed on the account."
    elif reason == "superseded":
        notice = "Your previous session ended because another device or session became active."

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        # 1. Check if account is on a 30-second administrative termination timeout
        remaining_timeout = ActiveSessionManager.get_termination_lockout_remaining(username)
        if remaining_timeout > 0:
            error = (
                f"Login Prohibited: Account '{username}' was terminated by the administrator. "
                f"A 30-second security timeout is in effect. You cannot log in for {remaining_timeout} more second(s). Please wait."
            )
            return render_template("login.html", error=error, notice=notice)

        user = UserModel.get_by_username(username)
        if user and UserModel.verify_password(user["password_hash"], password):
            # Extract client IP
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
            if client_ip and "," in client_ip:
                client_ip = client_ip.split(",")[0].strip()

            # Check single active session enforcement for THIS user account on different devices
            is_blocked, active_info = ActiveSessionManager.is_login_blocked(
                username=user["username"],
                client_ip=client_ip,
                current_session_token=session.get("session_token")
            )
            if is_blocked:
                if active_info and active_info.get("reason") == "timeout":
                    rem_sec = active_info.get("remaining", 30)
                    error = (
                        f"Login Prohibited: Account '{user['username']}' was terminated by the administrator. "
                        f"A 30-second security timeout is in effect. You cannot log in for {rem_sec} more second(s). Please wait."
                    )
                else:
                    active_ip = active_info.get("client_ip", "another device") if active_info else "another device"
                    error = (
                        f"Login Blocked: The account '{user['username']}' is already active on another device "
                        f"({active_ip}). Multiple devices cannot sign in with the same account simultaneously. "
                        f"Please log out from the other device before signing in."
                    )
                return render_template("login.html", error=error, notice=notice)

            # Generate unique session token for this device session
            session_token = secrets.token_hex(16)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["server_instance_id"] = Config.SERVER_INSTANCE_ID
            session["session_token"] = session_token

            user_agent = request.headers.get("User-Agent", "Unknown")
            ActiveSessionManager.register_session(
                user_id=user["id"],
                username=user["username"],
                role=user["role"],
                client_ip=client_ip,
                user_agent=user_agent,
                session_token=session_token
            )

            # Record system audit log
            SystemLogModel.log(
                username=user["username"],
                role=user["role"],
                action_type="AUTH_LOGIN",
                description=f"User '{user['username']}' signed in successfully",
                client_ip=client_ip
            )

            next_url = request.args.get("next") or url_for("dashboard")
            return redirect(next_url)
        else:
            error = "Invalid username or password. Default accounts: admin/admin123 or analyst/analyst123"
            
    return render_template("login.html", error=error, notice=notice)

@auth_bp.route("/logout")
def logout():
    username = session.get("username")
    role = session.get("role", "analyst")
    session_token = session.get("session_token")
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    if username:
        SystemLogModel.log(
            username=username,
            role=role,
            action_type="AUTH_LOGOUT",
            description=f"User '{username}' logged out",
            client_ip=client_ip
        )

    ActiveSessionManager.clear_user_session(username=username, session_token=session_token)
    session.clear()
    flash("You have been successfully logged out.", "info")
    return redirect(url_for("auth.login"))

@auth_bp.route("/api/auth/status")
def auth_status():
    if "user_id" in session:
        return jsonify({
            "authenticated": True,
            "username": session.get("username"),
            "role": session.get("role")
        })
    return jsonify({"authenticated": False})

@auth_bp.route("/profile", methods=["GET"])
@login_required
def profile():
    user = UserModel.get_by_id(session["user_id"])
    return render_template(
        "profile.html",
        user=user,
        username=session.get("username"),
        user_role=session.get("role")
    )

@auth_bp.route("/profile/change-username", methods=["POST"])
@login_required
def change_username_form():
    new_username = request.form.get("new_username", "").strip()
    current_password = request.form.get("current_password", "")

    old_username = session.get("username")
    success, msg = UserModel.update_username(session["user_id"], new_username, current_password)
    if success:
        ActiveSessionManager.clear_user_session(username=old_username)
        session["username"] = new_username
        ActiveSessionManager.register_session(
            user_id=session["user_id"],
            username=new_username,
            role=session.get("role", "analyst"),
            client_ip=request.headers.get("X-Forwarded-For", request.remote_addr),
            user_agent=request.headers.get("User-Agent", "Unknown"),
            session_token=session.get("session_token")
        )
        SystemLogModel.log(
            username=new_username,
            role=session.get("role", "analyst"),
            action_type="CREDENTIAL_UPDATE",
            description=f"Username changed from '{old_username}' to '{new_username}'",
            client_ip=request.headers.get("X-Forwarded-For", request.remote_addr)
        )
        flash(msg, "success")
    else:
        flash(msg, "danger")
    return redirect(url_for("auth.profile"))

@auth_bp.route("/profile/change-password", methods=["POST"])
@login_required
def change_password_form():
    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if new_password != confirm_password:
        flash("New passwords do not match.", "danger")
        return redirect(url_for("auth.profile"))

    success, msg = UserModel.update_password(session["user_id"], current_password, new_password)
    if success:
        SystemLogModel.log(
            username=session.get("username", "Unknown"),
            role=session.get("role", "analyst"),
            action_type="CREDENTIAL_UPDATE",
            description=f"Password updated successfully for account '{session.get('username')}'",
            client_ip=request.headers.get("X-Forwarded-For", request.remote_addr)
        )
        flash(msg, "success")
    else:
        flash(msg, "danger")
    return redirect(url_for("auth.profile"))

@auth_bp.route("/api/user/change-username", methods=["POST"])
@login_required
def api_change_username():
    data = request.get_json(silent=True) or request.form
    new_username = data.get("new_username", "").strip()
    current_password = data.get("current_password", "")

    old_username = session.get("username")
    success, msg = UserModel.update_username(session["user_id"], new_username, current_password)
    if success:
        ActiveSessionManager.clear_user_session(username=old_username)
        session["username"] = new_username
        ActiveSessionManager.register_session(
            user_id=session["user_id"],
            username=new_username,
            role=session.get("role", "analyst"),
            client_ip=request.headers.get("X-Forwarded-For", request.remote_addr),
            user_agent=request.headers.get("User-Agent", "Unknown"),
            session_token=session.get("session_token")
        )
        return jsonify({"success": True, "message": msg, "new_username": new_username})
    return jsonify({"success": False, "message": msg}), 400

@auth_bp.route("/api/user/change-password", methods=["POST"])
@login_required
def api_change_password():
    data = request.get_json(silent=True) or request.form
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    confirm_password = data.get("confirm_password", "")

    if new_password != confirm_password:
        return jsonify({"success": False, "message": "New passwords do not match."}), 400

    success, msg = UserModel.update_password(session["user_id"], current_password, new_password)
    if success:
        return jsonify({"success": True, "message": msg})
    return jsonify({"success": False, "message": msg}), 400

