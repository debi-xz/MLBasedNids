import time
import threading

class ActiveSessionManager:
    """
    Manages active single-session enforcement per user account (admin, analyst).
    
    Enforcement Rules:
    1. Admin and Analyst can login at the same time on different devices.
    2. Two or more 'admin' logins on different devices are NOT allowed.
    3. Two or more 'analyst' logins on different devices are NOT allowed.
    4. Re-logging in or renewing session on the SAME device / IP address is always permitted.
    5. When a user explicitly logs out, their active session is immediately cleared (0s delay).
    6. If a device becomes inactive (browser tab closed, no requests for > 60s), the session automatically expires.
    """
    _lock = threading.Lock()
    # Dictionary mapping username (lowercase) -> session info dict
    _active_sessions = {}
    # Dictionary tracking specific termination reasons per user ('terminated' vs 'superseded')
    _termination_reasons = {}
    # Dictionary tracking termination lockout expiry per user (timestamp)
    _terminated_timeouts = {}

    # Inactivity timeout (seconds) before an unclosed session is released.
    SESSION_INACTIVITY_TIMEOUT = 60
    # Lockout timeout (seconds) after administrative session termination
    TERMINATION_LOCKOUT_SECONDS = 30

    @classmethod
    def normalize_username(cls, username):
        return (username or "").strip().lower()

    @classmethod
    def get_active_session(cls, username):
        """Returns the active session dict for the given username, or None if inactive/expired."""
        uname = cls.normalize_username(username)
        with cls._lock:
            session_info = cls._active_sessions.get(uname)
            if not session_info:
                return None
            now = time.time()
            if now - session_info.get("last_activity", 0) > cls.SESSION_INACTIVITY_TIMEOUT:
                del cls._active_sessions[uname]
                return None
            return dict(session_info)

    @classmethod
    def register_session(cls, user_id, username, role, client_ip, user_agent, session_token):
        """Registers or updates the active session for this specific user."""
        uname = cls.normalize_username(username)
        with cls._lock:
            now = time.time()
            cls._active_sessions[uname] = {
                "user_id": user_id,
                "username": username,
                "role": role,
                "client_ip": client_ip or "127.0.0.1",
                "user_agent": user_agent or "Unknown",
                "session_token": session_token,
                "login_time": now,
                "last_activity": now
            }

    @classmethod
    def validate_session(cls, username, session_token):
        """
        Validates whether session_token matches the current active session for this user.
        Returns False if expired, nonexistent, or superseded by another session.
        """
        if not username or not session_token:
            return False
        uname = cls.normalize_username(username)
        with cls._lock:
            session_info = cls._active_sessions.get(uname)
            if not session_info:
                return False
            now = time.time()
            if now - session_info.get("last_activity", 0) > cls.SESSION_INACTIVITY_TIMEOUT:
                del cls._active_sessions[uname]
                return False
            return session_info.get("session_token") == session_token

    @classmethod
    def update_activity(cls, username, session_token):
        """Refreshes the heartbeat timestamp for this user's session."""
        if not username or not session_token:
            return False
        uname = cls.normalize_username(username)
        with cls._lock:
            session_info = cls._active_sessions.get(uname)
            if session_info and session_info.get("session_token") == session_token:
                session_info["last_activity"] = time.time()
                return True
            return False

    @classmethod
    def clear_user_session(cls, username=None, session_token=None):
        """
        Clears the active session for a user on logout.
        Can clear by username, session_token, or both.
        """
        with cls._lock:
            if username:
                uname = cls.normalize_username(username)
                cls._active_sessions.pop(uname, None)
            if session_token:
                to_delete = [
                    u for u, s in cls._active_sessions.items()
                    if s.get("session_token") == session_token
                ]
                for u in to_delete:
                    cls._active_sessions.pop(u, None)

    @classmethod
    def terminate_session(cls, username, lockout_seconds=30):
        """
        Forcibly terminates an active session by username.
        Marks reason as 'terminated' and applies a 30-second lockout timeout.
        Returns True if a session existed and was terminated, False otherwise.
        """
        if not username:
            return False
        uname = cls.normalize_username(username)
        with cls._lock:
            cls._termination_reasons[uname] = "terminated"
            cls._terminated_timeouts[uname] = time.time() + lockout_seconds
            if uname in cls._active_sessions:
                del cls._active_sessions[uname]
                return True
            return False

    @classmethod
    def terminate_all_sessions(cls, lockout_seconds=30):
        """Forcibly terminates all active sessions, marking termination reason and 30s lockout for each user."""
        with cls._lock:
            now = time.time()
            for uname in list(cls._active_sessions.keys()):
                cls._termination_reasons[uname] = "terminated"
                cls._terminated_timeouts[uname] = now + lockout_seconds
            cls._active_sessions.clear()

    @classmethod
    def get_termination_lockout_remaining(cls, username):
        """
        Returns the remaining seconds (int >= 1) of the 30-second termination timeout,
        or 0 if no timeout is active or the timeout has expired.
        """
        if not username:
            return 0
        uname = cls.normalize_username(username)
        with cls._lock:
            expires_at = cls._terminated_timeouts.get(uname)
            if not expires_at:
                return 0
            remaining = expires_at - time.time()
            if remaining <= 0:
                cls._terminated_timeouts.pop(uname, None)
                return 0
            return max(1, int(round(remaining)))

    @classmethod
    def clear_termination_lockout(cls, username=None):
        """Clears the termination timeout for a specific user or all users."""
        with cls._lock:
            if username:
                cls._terminated_timeouts.pop(cls.normalize_username(username), None)
            else:
                cls._terminated_timeouts.clear()

    @classmethod
    def get_and_clear_termination_reason(cls, username, session_token=None):
        """Returns the termination reason ('terminated' or 'superseded') and clears it."""
        if not username:
            return "superseded"
        uname = cls.normalize_username(username)
        with cls._lock:
            if uname in cls._termination_reasons:
                return cls._termination_reasons.pop(uname)
            return "superseded"

    @classmethod
    def is_login_blocked(cls, username, client_ip, current_session_token=None):
        """
        Checks if login for 'username' is blocked:
        1. By an active 30-second administrative termination timeout.
        2. By an active session on a DIFFERENT device.
        Returns: (is_blocked: bool, active_session_info: dict or None)
        """
        uname = cls.normalize_username(username)
        with cls._lock:
            # 1. Check administrative termination lockout first
            expires_at = cls._terminated_timeouts.get(uname)
            if expires_at:
                remaining = expires_at - time.time()
                if remaining > 0:
                    return True, {
                        "client_ip": "administrator timeout",
                        "reason": "timeout",
                        "remaining": max(1, int(round(remaining)))
                    }
                else:
                    cls._terminated_timeouts.pop(uname, None)

            session_info = cls._active_sessions.get(uname)
            if not session_info:
                return False, None

            now = time.time()
            if now - session_info.get("last_activity", 0) > cls.SESSION_INACTIVITY_TIMEOUT:
                # Inactive session has expired
                del cls._active_sessions[uname]
                return False, None

            # 1. If the current client already has the active session_token, allow continuity/renewal
            if current_session_token and session_info.get("session_token") == current_session_token:
                return False, None

            # 2. If login is from the SAME device / IP address, allow re-login on the same device
            active_ip = session_info.get("client_ip")
            req_ip = client_ip or "127.0.0.1"

            # Check if both are localhost variants (IPv4, IPv6, localhost name)
            is_same_localhost = (
                active_ip in ["127.0.0.1", "::1", "localhost"] and 
                req_ip in ["127.0.0.1", "::1", "localhost"]
            )
            if is_same_localhost or (active_ip and active_ip == req_ip):
                # Same device -> allowed (renews active session token on this device)
                return False, None

            # 3. Different device -> BLOCKED
            return True, dict(session_info)

    @classmethod
    def get_all_active_sessions(cls):
        """Returns list of all current active sessions."""
        with cls._lock:
            now = time.time()
            active_list = []
            expired_keys = []
            for u, s in cls._active_sessions.items():
                if now - s.get("last_activity", 0) > cls.SESSION_INACTIVITY_TIMEOUT:
                    expired_keys.append(u)
                else:
                    active_list.append(dict(s))
            for u in expired_keys:
                cls._active_sessions.pop(u, None)
            return active_list

    @classmethod
    def reset(cls):
        """Resets all active sessions and termination timeouts."""
        with cls._lock:
            cls._active_sessions.clear()
            cls._termination_reasons.clear()
            cls._terminated_timeouts.clear()
