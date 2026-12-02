import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Generate a unique instance identifier on every hosting startup.
# This ensures that when the server stops and restarts, all previous sessions are immediately invalidated.
SERVER_INSTANCE_ID = secrets.token_hex(16)

class Config:
    # Ephemeral key bound to this hosting process instance:
    SECRET_KEY = os.environ.get("SECRET_KEY") or f"ml-nids-session-{SERVER_INSTANCE_ID}"
    SERVER_INSTANCE_ID = SERVER_INSTANCE_ID
    DATABASE_PATH = os.path.join(BASE_DIR, "database", "nids.db")
    
    # Model and artifact directories
    MODEL_DIR = os.path.join(BASE_DIR, "models")
    DATA_DIR = os.path.join(BASE_DIR, "data")
    RAW_DATA_DIR = os.path.join(DATA_DIR, "raw")
    CICIDS2017_IMPROVED_ZIP = os.path.join(RAW_DATA_DIR, "cicids2017", "CICIDS2017_improved.zip")
    UNSW_NB15_TRAIN_CSV = os.path.join(RAW_DATA_DIR, "unsw_nb15", "UNSW_NB15_training-set.csv")
    UNSW_NB15_TEST_CSV = os.path.join(RAW_DATA_DIR, "unsw_nb15", "UNSW_NB15_testing-set.csv")
    
    # Sniffer configuration
    SNIFFER_INTERFACE = os.environ.get("SNIFFER_INTERFACE", None) # None defaults to default active interface
    FLOW_TIMEOUT_SECONDS = 2.0 # Inactive flow expiration time
    FLOW_MAX_PACKETS = 500 # Force flow emission after packet count threshold

    # Background SQLite incident write queue configuration
    SQLITE_WRITE_QUEUE_MAXSIZE = 1000 # Bounded queue capacity (drop_newest on overflow)
    SQLITE_WRITE_QUEUE_FLUSH_TIMEOUT = 5.0 # Max seconds to drain queued writes on shutdown
    
    # ML Model Configuration
    DEFAULT_MODEL = "random_forest"
    DETECTION_THRESHOLD = 0.50 # Anomaly probability threshold
    
    # Session Configuration (Auto-logout on server restart, persistent during active session)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = False # Set True in HTTPS production
    PERMANENT_SESSION_LIFETIME = 86400 # 24 hours standard lifetime

