import os

# ---------- MySQL via XAMPP ----------
DB_USER = os.environ.get("DB_USER", "root")
DB_PASS = os.environ.get("DB_PASS", "")  # set if you added a MySQL password
DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_NAME = os.environ.get("DB_NAME", "security_project")
DB_PORT = os.environ.get("DB_PORT", "3306")

SQLALCHEMY_DATABASE_URI = (
    f"mysql+pymysql://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
)

# Flask secret key
FLASK_SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "super-secret-key")

# Fernet key for encryption (if None, we generate one and print it)
FERNET_KEY = os.environ.get("FERNET_KEY", None)

# HMAC secret (must match on client + server)
HMAC_SECRET = os.environ.get("HMAC_SECRET", "hmac-secret-key")

# Root / superadmin username (special admin)
ROOT_ADMIN_USERNAME = os.environ.get("ROOT_ADMIN_USERNAME", "rootadmin")
