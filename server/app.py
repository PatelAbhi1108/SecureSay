import os
from functools import wraps

from flask import (
    Flask,
    request,
    jsonify,
    render_template,
    redirect,
    url_for,
    session,
)

from config import (
    SQLALCHEMY_DATABASE_URI,
    FLASK_SECRET_KEY,
    ROOT_ADMIN_USERNAME,
)
from models import db, User, DataEntry, ActivityLog
from encryption import (
    encrypt_sensitive,
    decrypt_sensitive,
    compute_hmac,
    verify_hmac,
)


def create_app():
    app = Flask(__name__)

    # ---------- BASIC CONFIG ----------
    app.config["SECRET_KEY"] = "patelabhi"
    app.config["SQLALCHEMY_DATABASE_URI"] = "mysql+pymysql://root:@localhost/secure_app_db"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)


    def log_activity(user: User | None, action: str, details: str | None = None):
        """Write a row into activity_logs."""
        try:
            log = ActivityLog(
                user_id=user.id if user else None,
                action=action,
                details=details,
            )
            db.session.add(log)
            db.session.commit()
        except Exception as e:
            print("[LOG ERROR]", e)

    def get_auth_user(data):
        """Used by JSON APIs – username + password in JSON."""
        username = data.get("username")
        password = data.get("password")
        if not username or not password:
            return None
        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(password):
            return None
        return user

    def get_session_user():
        """Used by web UI – username stored in session."""
        username = session.get("username")
        if not username:
            return None
        return User.query.filter_by(username=username).first()

    def is_admin(user: User) -> bool:
        return user is not None and user.role == "admin"

    def is_rootadmin(user: User) -> bool:
        return (
            user is not None
            and user.role == "admin"
            and user.username == ROOT_ADMIN_USERNAME
        )

    def login_required(role: str | None = None):
        """Decorator for web routes."""

        def decorator(f):
            @wraps(f)
            def wrapper(*args, **kwargs):
                user = get_session_user()
                if not user:
                    return redirect(url_for("web_login"))
                if role and user.role != role:
                    return redirect(url_for("web_login"))
                return f(user, *args, **kwargs)

            return wrapper

        return decorator

    # ====================================================
    #                 WEB UI ROUTES (HTML)
    # ====================================================

    # ----------------- LOGIN / LOGOUT / REGISTER -----------------

    @app.route("/web/login", methods=["GET", "POST"])
    def web_login():
        if request.method == "POST":
            username = request.form.get("username")
            password = request.form.get("password")

            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                session["username"] = user.username
                session["role"] = user.role
                log_activity(user, "LOGIN_WEB")

                if user.role == "admin":
                    return redirect(url_for("admin_dashboard"))
                elif user.role == "user":
                    return redirect(url_for("user_dashboard"))
                else:
                    return redirect(url_for("guest_dashboard"))

            return render_template("login.html", error="Invalid username or password")

        return render_template("login.html")

    @app.route("/web/logout")
    def web_logout():
        user = get_session_user()
        if user:
            log_activity(user, "LOGOUT_WEB")
        session.clear()
        return redirect(url_for("web_login"))

    @app.route("/web/register", methods=["GET", "POST"])
    def web_register():
        if request.method == "POST":
            username = request.form.get("username")
            password = request.form.get("password")

            if not username or not password:
                return render_template(
                    "register.html", error="Username and password required"
                )

            if User.query.filter_by(username=username).first():
                return render_template("register.html", error="User already exists")

            new_user = User(username=username, role="user")
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()
            log_activity(new_user, "REGISTER_WEB", "role=user")

            return render_template(
                "register.html",
                success="User registered as 'user'. You can now log in.",
            )

        return render_template("register.html")

    # ====================================================
    #                 ADMIN DASHBOARD
    # ====================================================

    @app.route("/web/admin/dashboard")
    @login_required(role="admin")
    def admin_dashboard(current_user):

        flash_message = session.pop("flash", None)

        # ---- Fetch DB Data ----
        entries = DataEntry.query.order_by(DataEntry.id.desc()).limit(20).all()
        logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(20).all()
        users = User.query.order_by(User.id.asc()).all()

        # ---- Build Entries View ----
        entries_view = []
        for e in entries:
            msg_bytes = (e.plaintext + e.encrypted_sensitive).encode()
            integrity_ok = verify_hmac(msg_bytes, e.hmac_value)
            try:
                decrypted = decrypt_sensitive(e.encrypted_sensitive)
            except Exception as ex:
                decrypted = f"Decryption error: {ex}"

            entries_view.append(
                {
                    "id": e.id,
                    "plaintext": e.plaintext,
                    "encrypted": e.encrypted_sensitive,
                    "decrypted": decrypted,
                    "hmac": e.hmac_value,
                    "integrity_ok": integrity_ok,
                }
            )

        # ============================================================
        #        BACKEND CHANGE DETECTION (phpMyAdmin edits)
        # ============================================================

        old_snapshot = session.get("snapshot", {})

        new_snapshot = {
            "users": [(u.id, u.username, u.role) for u in users],
            "entries": [(e.id, e.plaintext, e.encrypted_sensitive, e.hmac_value) for e in entries],
            "logs": [(l.id, l.user_id, l.action, l.details, str(l.timestamp)) for l in logs]
        }

        backend_popup = None
        if old_snapshot and old_snapshot != new_snapshot:
            backend_popup = "Some information in the database was modified."

        session["snapshot"] = new_snapshot

        # -------- Render Page --------
        return render_template(
            "dashboard_admin.html",
            user=current_user,
            entries=entries_view,
            logs=logs,
            users=users,
            flash_message=flash_message,
            backend_popup=backend_popup,
        )

    # ====================================================
    #           USER & GUEST DASHBOARDS
    # ====================================================

    @app.route("/web/user/dashboard")
    @login_required(role="user")
    def user_dashboard(current_user):
        entries = DataEntry.query.order_by(DataEntry.id.desc()).limit(20).all()
        entries_view = []
        for e in entries:
            integrity_ok = verify_hmac(
                (e.plaintext + e.encrypted_sensitive).encode(),
                e.hmac_value,
            )
            entries_view.append(
                {"id": e.id, "plaintext": e.plaintext, "integrity_ok": integrity_ok}
            )

        return render_template("dashboard_user.html", user=current_user, entries=entries_view)

    @app.route("/web/guest/dashboard")
    @login_required(role="guest")
    def guest_dashboard(current_user):
        return render_template("dashboard_guest.html", user=current_user)

    # ====================================================
    #                 SUBMIT DATA (WEB)
    # ====================================================

    @app.route("/web/submit-data", methods=["GET", "POST"])
    @login_required()
    def submit_data_web(current_user):

        if current_user.role == "guest":
            return render_template(
                "submit_data.html",
                error="Guests are not allowed to submit data.",
            )

        if request.method == "POST":
            plaintext = request.form.get("plaintext")
            sensitive = request.form.get("sensitive")

            if not plaintext or not sensitive:
                return render_template(
                    "submit_data.html",
                    error="Both plaintext and sensitive fields are required.",
                )

            encrypted_sensitive = encrypt_sensitive(sensitive)
            msg_bytes = (plaintext + encrypted_sensitive).encode()
            hmac_value = compute_hmac(msg_bytes)

            entry = DataEntry(
                plaintext=plaintext,
                encrypted_sensitive=encrypted_sensitive,
                hmac_value=hmac_value,
            )
            db.session.add(entry)
            db.session.commit()

            log_activity(
                current_user,
                "SUBMIT_DATA_WEB",
                f"entry_id={entry.id}, plaintext='{plaintext[:30]}...'",
            )

            if current_user.role == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("user_dashboard"))

        return render_template("submit_data.html")

    # ====================================================
    #               ADMIN ACTIONS (WEB)
    # ====================================================

    @app.route("/admin/delete-entry-web", methods=["POST"])
    @login_required(role="admin")
    def delete_entry_web(current_user):
        entry_id = request.form.get("entry_id")
        entry = DataEntry.query.get(entry_id)

        if not entry:
            session["flash"] = f"Entry {entry_id} not found."
        else:
            db.session.delete(entry)
            db.session.commit()
            log_activity(current_user, "DELETE_ENTRY_WEB", f"Deleted entry_id={entry_id}")
            session["flash"] = f"Entry {entry_id} deleted."

        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/change-role-web", methods=["POST"])
    @login_required(role="admin")
    def change_role_web(current_user):
        target_username = request.form.get("target_username")
        new_role = request.form.get("new_role")

        if new_role not in ("admin", "user", "guest"):
            session["flash"] = "Invalid role selected."
            return redirect(url_for("admin_dashboard"))

        target = User.query.filter_by(username=target_username).first()
        if not target:
            session["flash"] = f"User '{target_username}' not found."
            return redirect(url_for("admin_dashboard"))

        if target.username == ROOT_ADMIN_USERNAME:
            session["flash"] = "Cannot modify rootadmin."
            return redirect(url_for("admin_dashboard"))

        if target.role == "admin" and not is_rootadmin(current_user):
            session["flash"] = "Only rootadmin can modify admin accounts."
            return redirect(url_for("admin_dashboard"))

        old_role = target.role
        target.role = new_role
        db.session.commit()

        log_activity(current_user, "CHANGE_ROLE_WEB", f"{target.username}: {old_role} → {new_role}")

        session["flash"] = f"Role updated: {target.username} is now {new_role}."
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/delete-user-web", methods=["POST"])
    @login_required(role="admin")
    def delete_user_web(current_user):
        target_username = request.form.get("target_username")
        target = User.query.filter_by(username=target_username).first()

        if not target:
            session["flash"] = f"User '{target_username}' not found."
            return redirect(url_for("admin_dashboard"))

        if target.username == ROOT_ADMIN_USERNAME:
            session["flash"] = "Cannot delete rootadmin."
            return redirect(url_for("admin_dashboard"))

        if target.role == "admin" and not is_rootadmin(current_user):
            session["flash"] = "Only rootadmin can delete admin accounts."
            return redirect(url_for("admin_dashboard"))

        db.session.delete(target)
        db.session.commit()

        log_activity(
            current_user,
            "DELETE_USER_WEB",
            f"Deleted user '{target_username}' (role={target.role})",
        )

        session["flash"] = f"User '{target_username}' deleted."
        return redirect(url_for("admin_dashboard"))

    # ====================================================
    #           JSON API (client.py)
    # ====================================================

    @app.route("/")
    def home():
        return {"status": "HTTPS server running ✔"}

    @app.route("/register", methods=["POST"])
    def register_user_api():
        data = request.get_json() or {}
        username = data.get("username")
        password = data.get("password")
        role = data.get("role", "user")

        if not username or not password:
            return {"error": "username and password are required"}, 400

        if User.query.filter_by(username=username).first():
            return {"error": "User already exists"}, 409

        user = User(username=username, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        log_activity(user, f"REGISTER_API role={role}")

        return {"message": "User registered", "username": username, "role": role}, 201

    @app.route("/login", methods=["POST"])
    def login_user_api():
        data = request.get_json() or {}
        user = get_auth_user(data)
        if not user:
            return {"error": "Invalid credentials"}, 401

        log_activity(user, "LOGIN_API")

        return {"message": "Login successful", "username": user.username, "role": user.role}, 200

    @app.route("/data/submit", methods=["POST"])
    def submit_data_api():
        data = request.get_json() or {}
        user = get_auth_user(data)
        if not user:
            return {"error": "Authentication failed"}, 401

        plaintext = data.get("plaintext")
        sensitive = data.get("sensitive")

        if not plaintext or not sensitive:
            return {"error": "plaintext and sensitive fields are required"}, 400

        encrypted_sensitive = encrypt_sensitive(sensitive)
        hmac_value = compute_hmac((plaintext + encrypted_sensitive).encode())

        entry = DataEntry(
            plaintext=plaintext,
            encrypted_sensitive=encrypted_sensitive,
            hmac_value=hmac_value,
        )
        db.session.add(entry)
        db.session.commit()

        log_activity(user, "SUBMIT_DATA", f"entry_id={entry.id}")

        return {"message": "Data stored", "entry_id": entry.id}, 201

    @app.route("/admin/change-role", methods=["POST"])
    def change_role_api():
        data = request.get_json() or {}
        acting_user = get_auth_user(data)
        if not acting_user:
            return {"error": "Authentication failed"}, 401
        if not is_admin(acting_user):
            return {"error": "Only admins allowed"}, 403

        target_username = data.get("target_username")
        new_role = data.get("new_role")

        target = User.query.filter_by(username=target_username).first()
        if not target:
            return {"error": "User not found"}, 404

        if target.username == ROOT_ADMIN_USERNAME:
            return {"error": "Cannot change rootadmin"}, 403

        if target.role == "admin" and not is_rootadmin(acting_user):
            return {"error": "Only rootadmin can modify admins"}, 403

        old_role = target.role
        target.role = new_role
        db.session.commit()

        log_activity(acting_user, "CHANGE_ROLE", f"{old_role} → {new_role}")

        return {"message": "Role updated"}, 200

    return app


# ====================================================
#              APP ENTRYPOINT (HTTPS)
# ====================================================

if __name__ == "__main__":
    app = create_app()

    with app.app_context():
        db.create_all()
        root = User.query.filter_by(username=ROOT_ADMIN_USERNAME).first()
        if not root:
            root = User(username=ROOT_ADMIN_USERNAME, role="admin")
            root.set_password("rootpassword")
            db.session.add(root)
            db.session.commit()
            print("[INFO] rootadmin created with password 'rootpassword'")

    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ssl_cert = os.path.join(project_root, "ssl", "server.crt")
    ssl_key = os.path.join(project_root, "ssl", "server.key")

    print("[INFO] Using SSL cert:", ssl_cert)
    print("[INFO] Using SSL key :", ssl_key)
    print("\nServer running at: https://localhost:5000\n")

    app.run(host="0.0.0.0", port=5000, ssl_context=(ssl_cert, ssl_key), debug=True)
