import os
import uuid
import base64
from io import BytesIO
from functools import wraps

import requests

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort,
    send_file,
    session,
    jsonify
)

from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    login_required,
    current_user
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from sqlalchemy import or_

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import Config

from models import (
    db,
    User,
    Resource,
    AccessLog
)


app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

UPLOAD_FOLDER = os.path.join(
    app.root_path,
    "uploads"
)

os.makedirs(
    UPLOAD_FOLDER,
    exist_ok=True
)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

app.config["MAX_CONTENT_LENGTH"] = (
    16 * 1024 * 1024
)

CPABE_SERVICE_URL = os.environ.get(
    "CPABE_SERVICE_URL",
    "http://127.0.0.1:5050"
)


# --------------------------------------------------
# CSRF PROTECTION
# --------------------------------------------------

csrf = CSRFProtect()
csrf.init_app(app)


# --------------------------------------------------
# LOGIN MANAGER
# --------------------------------------------------

login_manager = LoginManager()
login_manager.init_app(app)

login_manager.login_view = "login"

login_manager.login_message = (
    "Please log in to access this page."
)

login_manager.login_message_category = "danger"


@login_manager.user_loader
def load_user(user_id):

    return db.session.get(
        User,
        int(user_id)
    )


# --------------------------------------------------
# ADMIN PROTECTION
# --------------------------------------------------

def admin_required(function):

    @wraps(function)
    def decorated_function(
        *args,
        **kwargs
    ):

        if not current_user.is_authenticated:

            return redirect(
                url_for("login")
            )

        if not current_user.is_admin:

            abort(403)

        return function(
            *args,
            **kwargs
        )

    return decorated_function


def security_operator_required(function):

    @wraps(function)
    def decorated_function(
        *args,
        **kwargs
    ):

        if not current_user.is_authenticated:

            return redirect(
                url_for("login")
            )

        if not current_user.is_security_operator:

            abort(403)

        return function(
            *args,
            **kwargs
        )

    return decorated_function


# --------------------------------------------------
# CP-ABE HELPERS
# --------------------------------------------------

def normalize_cpabe_value(value):

    return "".join(
        character
        for character in value.upper()
        if character.isalnum()
    )


def build_cpabe_policy(
    role,
    department,
    minimum_level
):

    role_token = (
        "ROLE"
        + normalize_cpabe_value(role)
    )

    department_token = (
        "DEPT"
        + normalize_cpabe_value(
            department
        )
    )

    level_token = (
        f"LEVEL{minimum_level}"
    )

    return (
        f"({role_token} AND "
        f"{department_token} AND "
        f"{level_token})"
    )


def cpabe_service_available():

    try:

        response = requests.get(
            f"{CPABE_SERVICE_URL}/health",
            timeout=3
        )

        return (
            response.status_code == 200
        )

    except requests.RequestException:

        return False


# --------------------------------------------------
# AUDIT LOG HELPER
# --------------------------------------------------

def create_audit_log(
    event_type,
    result,
    resource=None,
    resource_name=None,
    actor=None,
    actor_email=None,
    target_user=None,
    details=None
):

    if actor is None and current_user.is_authenticated:

        actor = current_user

    if actor_email is None and actor is not None:

        actor_email = actor.email

    if resource_name is None and resource is not None:

        resource_name = resource.original_filename

    audit_log = AccessLog(
        user_id=actor.id if actor is not None else None,
        actor_email=actor_email,
        target_user_id=(
            target_user.id
            if target_user is not None
            else None
        ),
        resource_id=(
            resource.id
            if resource is not None
            else None
        ),
        event_type=event_type,
        resource_name=resource_name,
        result=result,
        details=details,
        user_role=(
            actor.role
            if actor is not None
            else None
        ),
        user_department=(
            actor.department
            if actor is not None
            else None
        ),
        user_authorization_level=(
            actor.authorization_level
            if actor is not None
            else None
        )
    )

    db.session.add(audit_log)
    db.session.commit()


# --------------------------------------------------
# CHATBOT HELPERS
# --------------------------------------------------

def clean_chatbot_query(message):

    cleaned = message.lower()

    removable_words = [
        "show",
        "me",
        "find",
        "search",
        "for",
        "please",
        "resource",
        "resources",
        "file",
        "files",
        "i",
        "need",
        "want",
        "download",
        "get",
        "give",
        "open"
    ]

    for word in removable_words:

        cleaned = cleaned.replace(
            word,
            " "
        )

    cleaned = " ".join(
        cleaned.split()
    )

    return cleaned


def search_resources(search_text):

    if not search_text:

        return []

    search_pattern = (
        f"%{search_text}%"
    )

    return (
        Resource.query
        .filter(
            or_(
                Resource.original_filename.ilike(
                    search_pattern
                ),
                Resource.required_role.ilike(
                    search_pattern
                ),
                Resource.required_department.ilike(
                    search_pattern
                ),
                Resource.cpabe_policy.ilike(
                    search_pattern
                )
            )
        )
        .order_by(
            Resource.uploaded_at.desc()
        )
        .all()
    )


def get_chat_history():

    return session.get(
        "chat_history",
        []
    )


def save_chat_history(chat_history):

    session["chat_history"] = (
        chat_history[-30:]
    )

    session.modified = True


def add_chat_message(
    sender,
    message,
    resource_ids=None
):

    chat_history = (
        get_chat_history()
    )

    chat_history.append({
        "sender": sender,
        "message": message,
        "resource_ids": (
            resource_ids or []
        )
    })

    save_chat_history(
        chat_history
    )


def generate_chatbot_response(
    user_message
):

    lowered_message = (
        user_message.lower()
    )

    chatbot_message = ""
    matched_resources = []

    if (
        "what resources can i access"
        in lowered_message
        or "available resources"
        in lowered_message
        or "show all resources"
        in lowered_message
        or lowered_message
        == "resources"
    ):

        matched_resources = (
            Resource.query
            .order_by(
                Resource.uploaded_at.desc()
            )
            .all()
        )

        if matched_resources:

            chatbot_message = (
                "I found the protected "
                "resources below. Use "
                "Request & Download to ask "
                "the CP-ABE system for access."
            )

        else:

            chatbot_message = (
                "There are currently no "
                "protected resources."
            )

    elif (
        "my attributes"
        in lowered_message
        or "my role"
        in lowered_message
        or "my security"
        in lowered_message
    ):

        chatbot_message = (
            "Your current attributes are: "
            f"Role = "
            f"{current_user.role or 'Not assigned'}, "
            f"Department = "
            f"{current_user.department or 'Not assigned'}, "
            f"Authorization Level = "
            f"{current_user.authorization_level}."
        )

    elif "help" in lowered_message:

        chatbot_message = (
            "You can ask me to find a resource "
            "by filename, role, or department. "
            "For example: "
            "'show cybersecurity resources', "
            "'find classified report', or "
            "'what resources can I access?'."
        )

    else:

        search_text = (
            clean_chatbot_query(
                user_message
            )
        )

        matched_resources = (
            search_resources(
                search_text
            )
        )

        if matched_resources:

            chatbot_message = (
                f"I found "
                f"{len(matched_resources)} "
                f"matching protected "
                f"resource(s). Access is "
                f"still determined by CP-ABE."
            )

        else:

            chatbot_message = (
                "I could not find a protected "
                "resource matching that request. "
                "Try a filename, role, department, "
                "or type 'help'."
            )

    return (
        chatbot_message,
        matched_resources
    )


def serialize_resource(resource):

    return {
        "id": resource.id,
        "filename": (
            resource.original_filename
        ),
        "role": (
            resource.required_role
        ),
        "department": (
            resource.required_department
        ),
        "minimum_level": (
            resource.minimum_authorization_level
        ),
        "download_url": (
            url_for(
                "download_resource",
                resource_id=resource.id
            )
        )
    }


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():

    return render_template(
        "base.html"
    )


# --------------------------------------------------
# REGISTER
# --------------------------------------------------

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if current_user.is_authenticated:

        if current_user.is_admin:

            return redirect(
                url_for(
                    "admin_dashboard"
                )
            )

        if current_user.is_security_operator:

            return redirect(
                url_for(
                    "operator_dashboard"
                )
            )

        return redirect(
            url_for("dashboard")
        )

    if request.method == "POST":

        name = request.form[
            "name"
        ].strip()

        email = (
            request.form["email"]
            .strip()
            .lower()
        )

        password = request.form[
            "password"
        ]

        if len(name) < 2:

            flash(
                "Please enter a valid name.",
                "danger"
            )

            return redirect(
                url_for("register")
            )

        if len(password) < 8:

            flash(
                "Password must contain "
                "at least 8 characters.",
                "danger"
            )

            return redirect(
                url_for("register")
            )

        existing_user = (
            User.query.filter_by(
                email=email
            ).first()
        )

        if existing_user:

            flash(
                "An account with this "
                "email already exists.",
                "danger"
            )

            return redirect(
                url_for("register")
            )

        hashed_password = (
            generate_password_hash(
                password
            )
        )

        new_user = User(
            name=name,
            email=email,
            password_hash=hashed_password,
            role=None,
            department=None,
            authorization_level=1,
            is_admin=False,
            account_type="USER",
            active=True
        )

        db.session.add(
            new_user
        )

        db.session.commit()

        flash(
            "Registration successful! "
            "You can now log in.",
            "success"
        )

        return redirect(
            url_for("login")
        )

    return render_template(
        "register.html"
    )


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if current_user.is_authenticated:

        if current_user.is_admin:

            return redirect(
                url_for(
                    "admin_dashboard"
                )
            )

        if current_user.is_security_operator:

            return redirect(
                url_for(
                    "operator_dashboard"
                )
            )

        return redirect(
            url_for("dashboard")
        )

    if request.method == "POST":

        email = (
            request.form["email"]
            .strip()
            .lower()
        )

        password = request.form[
            "password"
        ]

        user = (
            User.query.filter_by(
                email=email
            ).first()
        )

        if not user:

            create_audit_log(
                "LOGIN_FAILED",
                "FAILED",
                actor_email=email,
                details="Unknown email address."
            )

            flash(
                "Invalid email or password.",
                "danger"
            )

            return render_template(
                "login.html"
            )

        if not check_password_hash(
            user.password_hash,
            password
        ):

            create_audit_log(
                "LOGIN_FAILED",
                "FAILED",
                actor=user,
                actor_email=email,
                details="Incorrect password."
            )

            flash(
                "Invalid email or password.",
                "danger"
            )

            return render_template(
                "login.html"
            )

        if not user.active:

            create_audit_log(
                "INACTIVE_ACCOUNT_LOGIN",
                "DENIED",
                actor=user,
                actor_email=email,
                details="Inactive account login attempt."
            )

            flash(
                "Your account has been "
                "deactivated. Please contact "
                "the administrator.",
                "danger"
            )

            return render_template(
                "login.html"
            )

        login_user(user)

        create_audit_log(
            "LOGIN_SUCCESS",
            "SUCCESS",
            actor=user,
            actor_email=email,
            details="User authenticated successfully."
        )

        session.pop(
            "chat_history",
            None
        )

        flash(
            "Login successful.",
            "success"
        )

        if user.is_admin:

            return redirect(
                url_for(
                    "admin_dashboard"
                )
            )

        if user.is_security_operator:

            return redirect(
                url_for(
                    "operator_dashboard"
                )
            )

        return redirect(
            url_for("dashboard")
        )

    return render_template(
        "login.html"
    )


# --------------------------------------------------
# USER DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    if current_user.is_admin:

        return redirect(
            url_for(
                "admin_dashboard"
            )
        )

    if current_user.is_security_operator:

        return redirect(
            url_for(
                "operator_dashboard"
            )
        )

    return render_template(
        "dashboard.html"
    )


# --------------------------------------------------
# PROFILE
# --------------------------------------------------

@app.route("/profile")
@login_required
def profile():

    return render_template(
        "profile.html"
    )


# --------------------------------------------------
# CHATBOT PAGE
# --------------------------------------------------

@app.route("/chatbot")
@login_required
def chatbot():

    if current_user.is_admin:

        return redirect(
            url_for(
                "admin_dashboard"
            )
        )

    if current_user.is_security_operator:

        return redirect(
            url_for(
                "operator_dashboard"
            )
        )

    chat_history = (
        get_chat_history()
    )

    resources_by_id = {
        resource.id: resource
        for resource
        in Resource.query.all()
    }

    return render_template(
        "chatbot.html",
        chat_history=chat_history,
        resources_by_id=resources_by_id
    )


# --------------------------------------------------
# FAST CHATBOT MESSAGE API
# --------------------------------------------------

@app.route(
    "/chatbot/message",
    methods=["POST"]
)
@login_required
def chatbot_message():

    if not current_user.is_normal_user:

        return jsonify({
            "success": False,
            "error": (
                "Chatbot is available "
                "to normal users only."
            )
        }), 403

    data = request.get_json(
        silent=True
    )

    if not data:

        return jsonify({
            "success": False,
            "error": "No message received."
        }), 400

    user_message = (
        str(
            data.get(
                "message",
                ""
            )
        ).strip()
    )

    if not user_message:

        return jsonify({
            "success": False,
            "error": (
                "Please enter a message."
            )
        }), 400

    lowered_message = user_message.lower()

    if "help" in lowered_message:

        chatbot_action = "HELP"

    elif (
        "my attributes" in lowered_message
        or "my role" in lowered_message
        or "my security" in lowered_message
    ):

        chatbot_action = "ATTRIBUTE_QUERY"

    elif (
        "what resources can i access" in lowered_message
        or "available resources" in lowered_message
        or "show all resources" in lowered_message
        or lowered_message == "resources"
    ):

        chatbot_action = "RESOURCE_LIST"

    else:

        chatbot_action = "RESOURCE_SEARCH"

    create_audit_log(
        "CHATBOT_USED",
        "SUCCESS",
        actor=current_user,
        actor_email=current_user.email,
        details=(
            f"Chatbot action: {chatbot_action}."
        )
    )

    add_chat_message(
        "user",
        user_message
    )

    (
        bot_message,
        matched_resources
    ) = generate_chatbot_response(
        user_message
    )

    resource_ids = [
        resource.id
        for resource
        in matched_resources
    ]

    add_chat_message(
        "bot",
        bot_message,
        resource_ids
    )

    resources = [
        serialize_resource(
            resource
        )
        for resource
        in matched_resources
    ]

    return jsonify({
        "success": True,
        "message": bot_message,
        "resources": resources
    })


# --------------------------------------------------
# USER RESOURCES
# --------------------------------------------------

@app.route("/resources")
@login_required
def user_resources():

    if current_user.is_admin:

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    if current_user.is_security_operator:

        return redirect(
            url_for(
                "operator_resources"
            )
        )

    resources = (
        Resource.query
        .order_by(
            Resource.uploaded_at.desc()
        )
        .all()
    )

    service_online = (
        cpabe_service_available()
    )

    return render_template(
        "user_resources.html",
        resources=resources,
        service_online=service_online
    )


# --------------------------------------------------
# SECURE RESOURCE DOWNLOAD
# --------------------------------------------------

@app.route(
    "/resources/<int:resource_id>/download",
    methods=["POST"]
)
@login_required
def download_resource(resource_id):

    if not current_user.is_normal_user:

        abort(403)

    resource = db.session.get(
        Resource,
        resource_id
    )

    if resource is None:

        abort(404)

    if (
        not current_user.role
        or not current_user.department
    ):

        create_audit_log(
            "RESOURCE_ACCESS",
            "DENIED",
            resource
        )

        flash(
            "Your security attributes "
            "have not been assigned.",
            "danger"
        )

        return redirect(
            request.referrer
            or url_for(
                "user_resources"
            )
        )

    if not cpabe_service_available():

        create_audit_log(
            "CPABE_SERVICE_UNAVAILABLE",
            "FAILED",
            resource=resource,
            actor=current_user,
            actor_email=current_user.email,
            details=(
                "CP-ABE service was unavailable "
                "during a resource access request."
            )
        )

        flash(
            "CP-ABE service is currently "
            "unavailable.",
            "danger"
        )

        return redirect(
            request.referrer
            or url_for(
                "user_resources"
            )
        )

    try:

        response = requests.post(
            (
                f"{CPABE_SERVICE_URL}"
                "/recover-key"
            ),
            json={
                "object_id": (
                    resource.cpabe_object_id
                ),
                "role": (
                    current_user.role
                ),
                "department": (
                    current_user.department
                ),
                "authorization_level": (
                    current_user.authorization_level
                )
            },
            timeout=15
        )

        response_data = (
            response.json()
        )

    except (
        requests.RequestException,
        ValueError
    ):

        create_audit_log(
            "CPABE_SERVICE_UNAVAILABLE",
            "FAILED",
            resource=resource,
            actor=current_user,
            actor_email=current_user.email,
            details=(
                "Communication with the CP-ABE "
                "service failed during key recovery."
            )
        )

        flash(
            "Could not communicate "
            "with the CP-ABE service.",
            "danger"
        )

        return redirect(
            request.referrer
            or url_for(
                "user_resources"
            )
        )

    if (
        response.status_code != 200
        or not response_data.get(
            "authorized"
        )
    ):

        create_audit_log(
            "RESOURCE_ACCESS",
            "DENIED",
            resource
        )

        flash(
            "Access denied. Your "
            "attributes do not satisfy "
            "this resource's CP-ABE policy.",
            "danger"
        )

        return redirect(
            request.referrer
            or url_for(
                "user_resources"
            )
        )

    try:

        aes_key = base64.b64decode(
            response_data[
                "aes_key"
            ],
            validate=True
        )

        nonce = base64.b64decode(
            resource.encryption_nonce,
            validate=True
        )

        encrypted_file_path = (
            os.path.join(
                app.config[
                    "UPLOAD_FOLDER"
                ],
                resource.stored_filename
            )
        )

        if not os.path.exists(
            encrypted_file_path
        ):

            create_audit_log(
                "ENCRYPTED_FILE_MISSING",
                "FAILED",
                resource=resource,
                actor=current_user,
                actor_email=current_user.email,
                details=(
                    "Encrypted resource file was "
                    "missing from local storage."
                )
            )

            create_audit_log(
                "RESOURCE_ACCESS",
                "DENIED",
                resource
            )

            flash(
                "Encrypted resource file "
                "was not found.",
                "danger"
            )

            return redirect(
                request.referrer
                or url_for(
                    "user_resources"
                )
            )

        with open(
            encrypted_file_path,
            "rb"
        ) as encrypted_file:

            encrypted_data = (
                encrypted_file.read()
            )

        aesgcm = AESGCM(
            aes_key
        )

        plaintext_data = (
            aesgcm.decrypt(
                nonce,
                encrypted_data,
                None
            )
        )

    except Exception:

        create_audit_log(
            "DECRYPTION_FAILED",
            "FAILED",
            resource=resource,
            actor=current_user,
            actor_email=current_user.email,
            details=(
                "AES-256-GCM resource decryption "
                "failed after CP-ABE key recovery."
            )
        )

        create_audit_log(
            "RESOURCE_ACCESS",
            "DENIED",
            resource
        )

        flash(
            "Resource decryption failed.",
            "danger"
        )

        return redirect(
            request.referrer
            or url_for(
                "user_resources"
            )
        )

    create_audit_log(
        "RESOURCE_ACCESS",
        "GRANTED",
        resource
    )

    return send_file(
        BytesIO(
            plaintext_data
        ),
        as_attachment=True,
        download_name=(
            resource.original_filename
        ),
        mimetype=(
            resource.file_type
            or "application/octet-stream"
        )
    )


# --------------------------------------------------
# CHANGE PASSWORD
# --------------------------------------------------

@app.route(
    "/change-password",
    methods=["GET", "POST"]
)
@login_required
def change_password():

    if request.method == "POST":

        current_password = (
            request.form[
                "current_password"
            ]
        )

        new_password = (
            request.form[
                "new_password"
            ]
        )

        confirm_password = (
            request.form[
                "confirm_password"
            ]
        )

        if not check_password_hash(
            current_user.password_hash,
            current_password
        ):

            flash(
                "Current password is incorrect.",
                "danger"
            )

            return redirect(
                url_for(
                    "change_password"
                )
            )

        if len(new_password) < 8:

            flash(
                "New password must contain "
                "at least 8 characters.",
                "danger"
            )

            return redirect(
                url_for(
                    "change_password"
                )
            )

        if (
            new_password
            != confirm_password
        ):

            flash(
                "New passwords do not match.",
                "danger"
            )

            return redirect(
                url_for(
                    "change_password"
                )
            )

        if check_password_hash(
            current_user.password_hash,
            new_password
        ):

            flash(
                "New password must be "
                "different from your "
                "current password.",
                "danger"
            )

            return redirect(
                url_for(
                    "change_password"
                )
            )

        current_user.password_hash = (
            generate_password_hash(
                new_password
            )
        )

        db.session.commit()

        flash(
            "Password changed successfully.",
            "success"
        )

        if current_user.is_admin:

            return redirect(
                url_for(
                    "admin_dashboard"
                )
            )

        if current_user.is_security_operator:

            return redirect(
                url_for(
                    "operator_dashboard"
                )
            )

        return redirect(
            url_for("dashboard")
        )

    return render_template(
        "change_password.html"
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout")
@login_required
def logout():

    create_audit_log(
        "LOGOUT",
        "SUCCESS",
        actor=current_user,
        actor_email=current_user.email,
        details="User logged out successfully."
    )

    session.pop(
        "chat_history",
        None
    )

    logout_user()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# --------------------------------------------------
# SECURITY OPERATOR DASHBOARD
# --------------------------------------------------

@app.route("/operator")
@security_operator_required
def operator_dashboard():

    total_events = AccessLog.query.count()

    login_success_count = (
        AccessLog.query.filter_by(
            event_type="LOGIN_SUCCESS"
        ).count()
    )

    failed_login_count = (
        AccessLog.query.filter(
            AccessLog.event_type.in_([
                "LOGIN_FAILED",
                "INACTIVE_ACCOUNT_LOGIN"
            ])
        ).count()
    )

    granted_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="GRANTED"
        ).count()
    )

    denied_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="DENIED"
        ).count()
    )

    resource_count = Resource.query.count()
    user_count = User.query.count()

    recent_events = (
        AccessLog.query
        .order_by(
            AccessLog.requested_at.desc()
        )
        .limit(10)
        .all()
    )

    service_online = cpabe_service_available()

    return render_template(
        "operator_dashboard.html",
        total_events=total_events,
        login_success_count=login_success_count,
        failed_login_count=failed_login_count,
        granted_count=granted_count,
        denied_count=denied_count,
        resource_count=resource_count,
        user_count=user_count,
        recent_events=recent_events,
        service_online=service_online
    )


# --------------------------------------------------
# SECURITY OPERATOR EVENT LOG
# --------------------------------------------------

@app.route("/operator/events")
@security_operator_required
def operator_events():

    event_filter = request.args.get(
        "event",
        ""
    ).strip()

    result_filter = request.args.get(
        "result",
        ""
    ).strip()

    query = AccessLog.query

    if event_filter:

        query = query.filter_by(
            event_type=event_filter
        )

    if result_filter:

        query = query.filter_by(
            result=result_filter
        )

    events = (
        query
        .order_by(
            AccessLog.requested_at.desc()
        )
        .all()
    )

    event_types = [
        row[0]
        for row in (
            db.session.query(
                AccessLog.event_type
            )
            .distinct()
            .order_by(
                AccessLog.event_type.asc()
            )
            .all()
        )
    ]

    return render_template(
        "operator_events.html",
        events=events,
        event_types=event_types,
        event_filter=event_filter,
        result_filter=result_filter
    )


# --------------------------------------------------
# SECURITY OPERATOR USERS - READ ONLY
# --------------------------------------------------

@app.route("/operator/users")
@security_operator_required
def operator_users():

    users = (
        User.query
        .order_by(
            User.id.asc()
        )
        .all()
    )

    return render_template(
        "operator_users.html",
        users=users
    )


# --------------------------------------------------
# SECURITY OPERATOR RESOURCES - READ ONLY
# --------------------------------------------------

@app.route("/operator/resources")
@security_operator_required
def operator_resources():

    resources = (
        Resource.query
        .order_by(
            Resource.uploaded_at.desc()
        )
        .all()
    )

    service_online = cpabe_service_available()

    return render_template(
        "operator_resources.html",
        resources=resources,
        service_online=service_online
    )


# --------------------------------------------------
# ADMIN DASHBOARD
# --------------------------------------------------

@app.route("/admin")
@admin_required
def admin_dashboard():

    search = request.args.get(
        "search",
        ""
    ).strip()

    query = User.query

    if search:

        search_pattern = (
            f"%{search}%"
        )

        query = query.filter(
            or_(
                User.name.ilike(
                    search_pattern
                ),
                User.email.ilike(
                    search_pattern
                ),
                User.role.ilike(
                    search_pattern
                ),
                User.department.ilike(
                    search_pattern
                )
            )
        )

    users = query.order_by(
        User.id.asc()
    ).all()

    total_users = (
        User.query.count()
    )

    admin_count = (
        User.query.filter_by(
            is_admin=True
        ).count()
    )

    normal_user_count = (
        User.query.filter_by(
            is_admin=False
        ).count()
    )

    active_user_count = (
        User.query.filter_by(
            active=True
        ).count()
    )

    resource_count = (
        Resource.query.count()
    )

    admin_event_types = [
        "RESOURCE_ACCESS",
        "RESOURCE_UPLOADED",
        "RESOURCE_DELETED"
    ]

    total_audit_events = (
        AccessLog.query.filter(
            AccessLog.event_type.in_(
                admin_event_types
            )
        ).count()
    )

    granted_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="GRANTED"
        ).count()
    )

    denied_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="DENIED"
        ).count()
    )

    recent_activity = (
        AccessLog.query
        .filter(
            AccessLog.event_type.in_(
                admin_event_types
            )
        )
        .order_by(
            AccessLog.requested_at.desc()
        )
        .limit(6)
        .all()
    )

    service_online = (
        cpabe_service_available()
    )

    return render_template(
        "admin_dashboard.html",
        users=users,
        total_users=total_users,
        admin_count=admin_count,
        normal_user_count=normal_user_count,
        active_user_count=active_user_count,
        resource_count=resource_count,
        total_audit_events=total_audit_events,
        granted_count=granted_count,
        denied_count=denied_count,
        recent_activity=recent_activity,
        service_online=service_online,
        search=search
    )


# --------------------------------------------------
# ADMIN AUDIT LOGS
# --------------------------------------------------

@app.route("/admin/access-logs")
@admin_required
def admin_access_logs():

    admin_event_types = [
        "RESOURCE_ACCESS",
        "RESOURCE_UPLOADED",
        "RESOURCE_DELETED"
    ]

    logs = (
        AccessLog.query
        .filter(
            AccessLog.event_type.in_(
                admin_event_types
            )
        )
        .order_by(
            AccessLog.requested_at.desc()
        )
        .all()
    )

    access_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS"
        ).count()
    )

    granted_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="GRANTED"
        ).count()
    )

    denied_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_ACCESS",
            result="DENIED"
        ).count()
    )

    upload_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_UPLOADED"
        ).count()
    )

    delete_count = (
        AccessLog.query.filter_by(
            event_type="RESOURCE_DELETED"
        ).count()
    )

    return render_template(
        "admin_access_logs.html",
        logs=logs,
        access_count=access_count,
        granted_count=granted_count,
        denied_count=denied_count,
        upload_count=upload_count,
        delete_count=delete_count
    )


# --------------------------------------------------
# ADMIN RESOURCE LIST
# --------------------------------------------------

@app.route(
    "/admin/resources"
)
@admin_required
def admin_resources():

    resources = (
        Resource.query
        .order_by(
            Resource.uploaded_at.desc()
        )
        .all()
    )

    service_online = (
        cpabe_service_available()
    )

    return render_template(
        "admin_resources.html",
        resources=resources,
        service_online=service_online
    )


# --------------------------------------------------
# ADMIN ENCRYPTED RESOURCE UPLOAD
# --------------------------------------------------

@app.route(
    "/admin/resources/upload",
    methods=["GET", "POST"]
)
@admin_required
def upload_resource():

    if request.method == "POST":

        uploaded_file = (
            request.files.get(
                "file"
            )
        )

        required_role = (
            request.form.get(
                "required_role",
                ""
            ).strip()
        )

        required_department = (
            request.form.get(
                "required_department",
                ""
            ).strip()
        )

        minimum_level = (
            request.form.get(
                "minimum_authorization_level"
            )
        )

        if (
            not uploaded_file
            or not uploaded_file.filename
        ):

            flash(
                "Please select a file.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        if (
            not required_role
            or not required_department
        ):

            flash(
                "Role and department "
                "are required.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        try:

            minimum_level = int(
                minimum_level
            )

        except (
            TypeError,
            ValueError
        ):

            flash(
                "Invalid authorization level.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        if (
            minimum_level < 1
            or minimum_level > 5
        ):

            flash(
                "Authorization level must "
                "be between 1 and 5.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        if not cpabe_service_available():

            flash(
                "CP-ABE service is offline. "
                "Start the Ubuntu CP-ABE "
                "service and try again.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        original_filename = (
            secure_filename(
                uploaded_file.filename
            )
        )

        if not original_filename:

            flash(
                "Invalid filename.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        plaintext_data = (
            uploaded_file.read()
        )

        if not plaintext_data:

            flash(
                "The selected file is empty.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        aes_key = AESGCM.generate_key(
            bit_length=256
        )

        nonce = os.urandom(
            12
        )

        aesgcm = AESGCM(
            aes_key
        )

        encrypted_data = (
            aesgcm.encrypt(
                nonce,
                plaintext_data,
                None
            )
        )

        cpabe_policy = (
            build_cpabe_policy(
                required_role,
                required_department,
                minimum_level
            )
        )

        aes_key_base64 = (
            base64.b64encode(
                aes_key
            ).decode(
                "utf-8"
            )
        )

        try:

            response = requests.post(
                (
                    f"{CPABE_SERVICE_URL}"
                    "/protect-key"
                ),
                json={
                    "policy": (
                        cpabe_policy
                    ),
                    "aes_key": (
                        aes_key_base64
                    )
                },
                timeout=15
            )

            response_data = (
                response.json()
            )

        except (
            requests.RequestException,
            ValueError
        ):

            flash(
                "Could not communicate "
                "with the CP-ABE service.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        if (
            response.status_code != 200
            or not response_data.get(
                "success"
            )
        ):

            flash(
                response_data.get(
                    "error",
                    "CP-ABE key protection failed."
                ),
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        cpabe_object_id = (
            response_data.get(
                "object_id"
            )
        )

        encrypted_filename = (
            f"{uuid.uuid4().hex}.enc"
        )

        encrypted_file_path = (
            os.path.join(
                app.config[
                    "UPLOAD_FOLDER"
                ],
                encrypted_filename
            )
        )

        try:

            with open(
                encrypted_file_path,
                "wb"
            ) as encrypted_file:

                encrypted_file.write(
                    encrypted_data
                )

            resource = Resource(
                original_filename=(
                    original_filename
                ),
                stored_filename=(
                    encrypted_filename
                ),
                file_type=(
                    uploaded_file.mimetype
                ),
                uploader_id=(
                    current_user.id
                ),
                required_role=(
                    required_role
                ),
                required_department=(
                    required_department
                ),
                minimum_authorization_level=(
                    minimum_level
                ),
                cpabe_policy=(
                    cpabe_policy
                ),
                cpabe_object_id=(
                    cpabe_object_id
                ),
                encryption_nonce=(
                    base64.b64encode(
                        nonce
                    ).decode(
                        "utf-8"
                    )
                )
            )

            db.session.add(
                resource
            )

            db.session.commit()

            create_audit_log(
                "RESOURCE_UPLOADED",
                "SUCCESS",
                resource
            )

        except Exception:

            db.session.rollback()

            if os.path.exists(
                encrypted_file_path
            ):

                os.remove(
                    encrypted_file_path
                )

            flash(
                "Resource storage failed.",
                "danger"
            )

            return redirect(
                url_for(
                    "upload_resource"
                )
            )

        flash(
            "Resource encrypted with "
            "AES-256-GCM and its key "
            "protected using CP-ABE.",
            "success"
        )

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    return render_template(
        "upload_resource.html"
    )


# --------------------------------------------------
# DELETE RESOURCE
# --------------------------------------------------

@app.route(
    "/admin/resources/<int:resource_id>/delete",
    methods=["POST"]
)
@admin_required
def delete_resource(resource_id):

    resource = db.session.get(
        Resource,
        resource_id
    )

    if resource is None:

        abort(404)

    if not cpabe_service_available():

        flash(
            "Resource was not deleted because "
            "the CP-ABE service is offline.",
            "danger"
        )

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    resource_name = (
        resource.original_filename
    )

    encrypted_file_path = (
        os.path.join(
            app.config[
                "UPLOAD_FOLDER"
            ],
            resource.stored_filename
        )
    )

    try:

        response = requests.post(
            (
                f"{CPABE_SERVICE_URL}"
                "/delete-key"
            ),
            json={
                "object_id": (
                    resource.cpabe_object_id
                )
            },
            timeout=10
        )

        response_data = (
            response.json()
        )

    except (
        requests.RequestException,
        ValueError
    ):

        flash(
            "Could not communicate with "
            "the CP-ABE service. "
            "Resource was not deleted.",
            "danger"
        )

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    if (
        response.status_code != 200
        or not response_data.get(
            "success"
        )
    ):

        flash(
            response_data.get(
                "error",
                "CP-ABE key cleanup failed. "
                "Resource was not deleted."
            ),
            "danger"
        )

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    try:

        if os.path.exists(
            encrypted_file_path
        ):

            os.remove(
                encrypted_file_path
            )

        db.session.delete(
            resource
        )

        db.session.commit()

        create_audit_log(
            "RESOURCE_DELETED",
            "SUCCESS",
            resource=None,
            resource_name=resource_name
        )

    except Exception:

        db.session.rollback()

        flash(
            "Local resource cleanup failed. "
            "Please check the resource manually.",
            "danger"
        )

        return redirect(
            url_for(
                "admin_resources"
            )
        )

    flash(
        f"{resource_name} was deleted "
        f"successfully.",
        "success"
    )

    return redirect(
        url_for(
            "admin_resources"
        )
    )


# --------------------------------------------------
# EDIT USER ATTRIBUTES
# --------------------------------------------------

@app.route(
    "/admin/user/<int:user_id>/edit",
    methods=["GET", "POST"]
)
@admin_required
def edit_user(user_id):

    user = db.session.get(
        User,
        user_id
    )

    if user is None:

        abort(404)

    if request.method == "POST":

        role = (
            request.form[
                "role"
            ].strip()
        )

        department = (
            request.form[
                "department"
            ].strip()
        )

        try:

            authorization_level = int(
                request.form[
                    "authorization_level"
                ]
            )

        except ValueError:

            flash(
                "Authorization level "
                "must be a number.",
                "danger"
            )

            return redirect(
                url_for(
                    "edit_user",
                    user_id=user.id
                )
            )

        if (
            authorization_level < 1
            or authorization_level > 5
        ):

            flash(
                "Authorization level must "
                "be between 1 and 5.",
                "danger"
            )

            return redirect(
                url_for(
                    "edit_user",
                    user_id=user.id
                )
            )

        old_role = user.role
        old_department = user.department
        old_authorization_level = (
            user.authorization_level
        )

        user.role = (
            role
            if role
            else None
        )

        user.department = (
            department
            if department
            else None
        )

        user.authorization_level = (
            authorization_level
        )

        db.session.commit()

        details = (
            f"Role: {old_role or 'Not assigned'} -> "
            f"{user.role or 'Not assigned'}; "
            f"Department: "
            f"{old_department or 'Not assigned'} -> "
            f"{user.department or 'Not assigned'}; "
            f"Authorization Level: "
            f"{old_authorization_level} -> "
            f"{user.authorization_level}"
        )

        create_audit_log(
            "USER_ATTRIBUTES_CHANGED",
            "SUCCESS",
            actor=current_user,
            actor_email=current_user.email,
            target_user=user,
            details=details
        )

        flash(
            f"Attributes updated "
            f"for {user.name}.",
            "success"
        )

        return redirect(
            url_for(
                "admin_dashboard"
            )
        )

    return render_template(
        "edit_user.html",
        user=user
    )


# --------------------------------------------------
# ACTIVATE / DEACTIVATE USER
# --------------------------------------------------

@app.route(
    "/admin/user/<int:user_id>/toggle-active",
    methods=["POST"]
)
@admin_required
def toggle_user_active(user_id):

    user = db.session.get(
        User,
        user_id
    )

    if user is None:

        abort(404)

    if user.id == current_user.id:

        flash(
            "You cannot deactivate "
            "your own administrator "
            "account.",
            "danger"
        )

        return redirect(
            url_for(
                "admin_dashboard"
            )
        )

    user.active = (
        not user.active
    )

    db.session.commit()

    if user.active:

        create_audit_log(
            "USER_ACTIVATED",
            "SUCCESS",
            actor=current_user,
            actor_email=current_user.email,
            target_user=user,
            details=(
                f"Account activated for "
                f"{user.name} ({user.email})."
            )
        )

        flash(
            f"{user.name}'s account "
            "has been activated.",
            "success"
        )

    else:

        create_audit_log(
            "USER_DEACTIVATED",
            "SUCCESS",
            actor=current_user,
            actor_email=current_user.email,
            target_user=user,
            details=(
                f"Account deactivated for "
                f"{user.name} ({user.email})."
            )
        )

        flash(
            f"{user.name}'s account "
            "has been deactivated.",
            "success"
        )

    return redirect(
        url_for(
            "admin_dashboard"
        )
    )


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "403.html"
    ), 403


@app.errorhandler(413)
def file_too_large(error):

    flash(
        "File is too large. "
        "Maximum upload size is 16 MB.",
        "danger"
    )

    return redirect(
        url_for(
            "upload_resource"
        )
    )


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    with app.app_context():

        db.create_all()

    app.run(
        host=os.environ.get("FLASK_HOST", "127.0.0.1"),
        port=int(os.environ.get("FLASK_PORT", "5000")),
        debug=False
    )