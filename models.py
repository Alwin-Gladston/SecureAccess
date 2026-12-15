from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime


db = SQLAlchemy()


# --------------------------------------------------
# USER MODEL
# --------------------------------------------------

class User(UserMixin, db.Model):

    __tablename__ = "users"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    name = db.Column(
        db.String(100),
        nullable=False
    )

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    role = db.Column(
        db.String(50),
        nullable=True
    )

    department = db.Column(
        db.String(100),
        nullable=True
    )

    authorization_level = db.Column(
        db.Integer,
        default=1
    )

    # Kept temporarily for compatibility
    # with the existing application.
    is_admin = db.Column(
        db.Boolean,
        default=False
    )

    # New system-level account role.
    #
    # ADMIN
    # SECURITY_OPERATOR
    # USER
    account_type = db.Column(
        db.String(30),
        nullable=False,
        default="USER"
    )

    active = db.Column(
        db.Boolean,
        default=True,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    @property
    def is_active(self):
        return self.active

    @property
    def is_security_operator(self):

        return (
            self.account_type
            == "SECURITY_OPERATOR"
        )

    @property
    def is_normal_user(self):

        return (
            self.account_type
            == "USER"
        )

    def __repr__(self):
        return f"<User {self.email}>"


# --------------------------------------------------
# RESOURCE MODEL
# --------------------------------------------------

class Resource(db.Model):

    __tablename__ = "resources"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    original_filename = db.Column(
        db.String(255),
        nullable=False
    )

    stored_filename = db.Column(
        db.String(255),
        nullable=False
    )

    file_type = db.Column(
        db.String(100),
        nullable=True
    )

    uploader_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    required_role = db.Column(
        db.String(100),
        nullable=False
    )

    required_department = db.Column(
        db.String(100),
        nullable=False
    )

    minimum_authorization_level = db.Column(
        db.Integer,
        nullable=False
    )

    cpabe_policy = db.Column(
        db.Text,
        nullable=False
    )

    cpabe_object_id = db.Column(
        db.String(64),
        nullable=True
    )

    encryption_nonce = db.Column(
        db.String(64),
        nullable=True
    )

    uploaded_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    uploader = db.relationship(
        "User",
        backref="uploaded_resources"
    )

    def __repr__(self):

        return (
            f"<Resource "
            f"{self.original_filename}>"
        )


# --------------------------------------------------
# SECURITY / AUDIT EVENT MODEL
# --------------------------------------------------

class AccessLog(db.Model):

    __tablename__ = "access_logs"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    # User who performed the action.
    # Nullable because failed login attempts may
    # use an email that has no existing account.
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=True
    )

    actor_email = db.Column(
        db.String(120),
        nullable=True
    )

    # Optional user affected by the action.
    #
    # Example:
    # Admin changes Test User's attributes.
    target_user_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "users.id",
            ondelete="SET NULL"
        ),
        nullable=True
    )

    resource_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "resources.id",
            ondelete="SET NULL"
        ),
        nullable=True
    )

    event_type = db.Column(
        db.String(50),
        nullable=False,
        default="RESOURCE_ACCESS"
    )

    resource_name = db.Column(
        db.String(255),
        nullable=True
    )

    result = db.Column(
        db.String(20),
        nullable=False
    )

    # Human-readable event information.
    #
    # Example:
    # Authorization Level: 2 -> 4
    details = db.Column(
        db.Text,
        nullable=True
    )

    # Snapshot of the actor's CP-ABE
    # attributes when relevant.
    user_role = db.Column(
        db.String(100),
        nullable=True
    )

    user_department = db.Column(
        db.String(100),
        nullable=True
    )

    user_authorization_level = db.Column(
        db.Integer,
        nullable=True
    )

    requested_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    # Actor relationship.
    user = db.relationship(
        "User",
        foreign_keys=[user_id],
        backref="security_events"
    )

    # Target-user relationship.
    target_user = db.relationship(
        "User",
        foreign_keys=[target_user_id]
    )

    resource = db.relationship(
        "Resource",
        backref="access_logs",
        passive_deletes=True
    )

    def __repr__(self):

        return (
            f"<AccessLog "
            f"{self.event_type} "
            f"{self.result}>"
        )