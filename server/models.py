from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    # roles: admin / user / guest
    role = db.Column(db.String(10), nullable=False, default="guest")

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class DataEntry(db.Model):
    __tablename__ = "data_entries"

    id = db.Column(db.Integer, primary_key=True)
    plaintext = db.Column(db.Text, nullable=False)
    encrypted_sensitive = db.Column(db.Text, nullable=False)
    hmac_value = db.Column(db.String(255), nullable=False)
    


class ActivityLog(db.Model):
    """
    For extra credit:
    Logs important security-relevant actions.
    """
    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    action = db.Column(db.String(255), nullable=False)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User", backref="activities")
