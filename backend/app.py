import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

import click
import pymupdf
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_file, send_from_directory
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import deferred
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv(Path(__file__).with_name(".env"))

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]

db = SQLAlchemy(app)
migrate = Migrate(app, db)

SESSION_COOKIE = "trustvault_session"
SESSION_DURATION = timedelta(hours=8)
RESET_TOKEN_DURATION = timedelta(minutes=15)
SECURE_COOKIE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
MAX_PDF_SIZE = 5 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_PDF_SIZE + 1024 * 1024


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, server_default="user")


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)


class LoginSession(db.Model):
    __tablename__ = "login_sessions"

    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    chain_position = db.Column(db.BigInteger, nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
    __table_args__ = (
        db.UniqueConstraint("chain_position", name="uq_audit_logs_chain_position"),
    )

    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    action = db.Column(db.String(30), nullable=False)
    document_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.now(),
    )


class AuditChainState(db.Model):
    __tablename__ = "audit_chain_state"

    id = db.Column(db.Integer, primary_key=True)
    last_position = db.Column(db.BigInteger, nullable=False)
    last_hash = db.Column(db.String(64), nullable=False)
    __table_args__ = (
        db.CheckConstraint("id = 1", name="ck_audit_chain_state_singleton"),
    )


class Document(db.Model):
    __tablename__ = "documents"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    content = deferred(db.Column(db.LargeBinary, nullable=False))
    deleted_at = db.Column(db.DateTime(timezone=True), nullable=True)


class DocumentPermission(db.Model):
    __tablename__ = "document_permissions"

    document_id = db.Column(
        db.Integer,
        db.ForeignKey("documents.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    permission = db.Column(db.String(8), nullable=False)

    __table_args__ = (
        db.CheckConstraint(
            "permission IN ('view', 'download')",
            name="ck_document_permissions_level",
        ),
    )


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def reset_mail_settings():
    origin = os.environ.get("APP_PUBLIC_URL", "").strip().rstrip("/")
    provider = os.environ.get("RESET_EMAIL_PROVIDER", "smtp").strip().lower()
    loopback = {"localhost", "127.0.0.1", "::1"}
    try:
        url = urlsplit(origin)
        url.port  # Validate an explicit port, if present.
    except ValueError:
        return None

    if not url.hostname or url.username or url.password or url.query or url.fragment or url.path:
        return None

    if provider == "gmail":
        sender = os.environ.get("GMAIL_SENDER", "").strip()
        client_id = os.environ.get("GMAIL_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GMAIL_CLIENT_SECRET", "").strip()
        refresh_token = os.environ.get("GMAIL_REFRESH_TOKEN", "").strip()
        if url.scheme != "https" or not all((sender, client_id, client_secret, refresh_token)):
            return None
        return {
            "origin": origin,
            "sender": sender,
            "gmail_oauth": {
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        }

    if provider == "resend":
        api_key = os.environ.get("RESEND_API_KEY", "").strip()
        sender = os.environ.get("RESET_EMAIL_FROM", "").strip()
        if url.scheme != "https" or not api_key or not sender:
            return None
        return {"origin": origin, "sender": sender, "api_key": api_key}

    if provider != "smtp":
        return None
    if not (url.scheme == "https" or (url.scheme == "http" and url.hostname in loopback)):
        return None

    host = os.environ.get("SMTP_HOST", "").strip()
    sender = os.environ.get("SMTP_FROM", "").strip()
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError:
        return None
    if not host or not sender or not 1 <= port <= 65535:
        return None

    username = os.environ.get("SMTP_USERNAME", "")
    password = os.environ.get("SMTP_PASSWORD", "")
    if bool(username) != bool(password):
        return None
    use_tls = os.environ.get("SMTP_STARTTLS", "true").lower() == "true"
    if not use_tls and (host not in loopback or username):
        return None

    return {
        "origin": origin,
        "sender": sender,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "use_tls": use_tls,
    }


def send_gmail_message(oauth, message):
    token_request = Request(
        "https://oauth2.googleapis.com/token",
        data=urlencode(oauth).encode("ascii"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urlopen(token_request, timeout=8) as response:
            token_data = json.load(response)
    except HTTPError as error:
        raise OSError(f"Google OAuth token refresh failed (HTTP {error.code}).") from None

    access_token = token_data.get("access_token") if isinstance(token_data, dict) else None
    if not isinstance(access_token, str) or not access_token:
        raise OSError("Google OAuth did not return an access token.")

    raw = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
    send_request = Request(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        data=json.dumps({"raw": raw}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urlopen(send_request, timeout=8) as response:
        if not 200 <= response.status < 300:
            raise OSError("Gmail did not accept the message.")


def send_reset_email(settings, recipient, token):
    subject = "Reset your TrustVault password"
    body = (
        "Open this link to reset your TrustVault password:\n\n"
        f"{settings['origin']}/#reset-token={token}\n\n"
        "This link expires in 15 minutes and can be used once. "
        "If you did not request a reset, ignore this email.\n"
    )

    if "api_key" in settings:
        payload = json.dumps({
            "from": settings["sender"],
            "to": [recipient],
            "subject": subject,
            "text": body,
        }).encode("utf-8")
        outbound = Request(
            "https://api.resend.com/emails",
            data=payload,
            headers={
                "Authorization": f"Bearer {settings['api_key']}",
                "Content-Type": "application/json",
                "User-Agent": "TrustVault/1.0",
            },
            method="POST",
        )
        with urlopen(outbound, timeout=8) as response:
            if not 200 <= response.status < 300:
                raise OSError("Resend did not accept the email.")
        return

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings["sender"]
    message["To"] = recipient
    message.set_content(body)
    if "gmail_oauth" in settings:
        send_gmail_message(settings["gmail_oauth"], message)
        return

    with smtplib.SMTP(settings["host"], settings["port"], timeout=8) as smtp:
        if settings["use_tls"]:
            smtp.starttls(context=ssl.create_default_context())
        if settings["username"]:
            smtp.login(settings["username"], settings["password"])
        smtp.send_message(message)


def session_from_cookie():
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None

    return db.session.get(LoginSession, hash_token(token))


def current_user_id():
    login_session = session_from_cookie()
    if login_session is None or login_session.expires_at <= datetime.now(timezone.utc):
        return None

    return login_session.user_id


@app.errorhandler(413)
def request_too_large(_error):
    return {"error": "Upload request is too large. Choose a PDF up to 5 MB."}, 413


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/signup")
def signup():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"error": "Send email and password as JSON."}, 400

    email = data.get("email")
    password = data.get("password")

    if not isinstance(email, str) or not isinstance(password, str):
        return {"error": "Email and password are required."}, 400

    email = email.strip().lower()
    if len(email) > 254 or email.count("@") != 1:
        return {"error": "Enter a valid email address."}, 400

    local_part, domain = email.split("@")
    if not local_part or not domain or any(char.isspace() for char in email):
        return {"error": "Enter a valid email address."}, 400

    if not 12 <= len(password) <= 128:
        return {"error": "Password must be 12 to 128 characters."}, 400

    user = User(email=email, password_hash=generate_password_hash(password))
    db.session.add(user)

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {"error": "An account with this email already exists."}, 409

    return {"id": user.id, "email": user.email}, 201


@app.post("/login")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"error": "Send email and password as JSON."}, 400

    email = data.get("email")
    password = data.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return {"error": "Email and password are required."}, 400

    email = email.strip().lower()
    if len(email) > 254 or not 12 <= len(password) <= 128:
        return {"error": "Invalid email or password."}, 401

    user = db.session.scalar(db.select(User).where(User.email == email).with_for_update())
    if user is None or not check_password_hash(user.password_hash, password):
        return {"error": "Invalid email or password."}, 401

    previous_session = session_from_cookie()
    if previous_session is not None:
        db.session.delete(previous_session)

    token = secrets.token_urlsafe(32)
    db.session.add(
        LoginSession(
            token_hash=hash_token(token),
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + SESSION_DURATION,
        )
    )
    append_audit(actor_id=user.id, action="login")
    db.session.commit()

    response = jsonify({"message": "Logged in.", "email": email})
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(SESSION_DURATION.total_seconds()),
        httponly=True,
        samesite="Lax",
        secure=SECURE_COOKIE,
    )
    return response


@app.post("/forgot-password")
def forgot_password():
    data = request.get_json(silent=True)
    email = data.get("email") if isinstance(data, dict) else None
    if not isinstance(email, str) or not 1 <= len(email.strip()) <= 254:
        return {"error": "Enter your email address."}, 400
    email = email.strip().lower()
    if email.count("@") != 1 or email.startswith("@") or email.endswith("@"):
        return {"error": "Enter your email address."}, 400

    settings = reset_mail_settings()
    if settings is None:
        return {"error": "Password reset email is not configured."}, 503

    result = {"message": "If the account exists, a password reset link will be sent."}
    user = db.session.scalar(db.select(User).where(User.email == email).with_for_update())
    if user is None:
        return result, 202

    now = datetime.now(timezone.utc)
    recent = db.session.scalar(
        db.select(PasswordResetToken.id)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.expires_at > now + RESET_TOKEN_DURATION - timedelta(minutes=1),
        )
        .limit(1)
    )
    if recent is not None:
        return result, 202

    token = secrets.token_urlsafe(32)
    db.session.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=now + RESET_TOKEN_DURATION,
        )
    )
    db.session.commit()

    try:
        send_reset_email(settings, email, token)
    except HTTPError as error:
        app.logger.warning("Password reset email API returned HTTP %s.", error.code)
    except (OSError, ValueError, smtplib.SMTPException):
        app.logger.warning("Password reset email delivery failed. Check the configured email provider.")
    return result, 202


@app.post("/reset-password")
def reset_password():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"error": "Send the reset token and new password."}, 400

    token = data.get("token")
    password = data.get("password")
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return {"error": "Password must be 12 to 128 characters."}, 400
    invalid = {"error": "This reset link is invalid or has expired."}
    if not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
        return invalid, 400

    token_digest = hash_token(token)
    user_id = db.session.scalar(
        db.select(PasswordResetToken.user_id).where(
            PasswordResetToken.token_hash == token_digest
        )
    )
    if user_id is None:
        return invalid, 400

    # Serialize recovery and login for the same account.
    user = db.session.get(User, user_id, with_for_update=True)
    if user is None:
        return invalid, 400

    now = datetime.now(timezone.utc)
    claimed = db.session.execute(
        db.update(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == token_digest,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
        )
        .values(used_at=now)
        .returning(PasswordResetToken.id)
    ).scalar_one_or_none()
    if claimed is None:
        return invalid, 400

    user.password_hash = generate_password_hash(password)
    db.session.execute(
        db.update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user_id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    db.session.execute(db.delete(LoginSession).where(LoginSession.user_id == user_id))
    append_audit(actor_id=user_id, action="password_reset")
    db.session.commit()
    return {"message": "Password updated. Log in with your new password."}


@app.get("/me")
def me():
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    user = db.session.get(User, user_id)
    response = jsonify({"id": user.id, "email": user.email, "role": user.role})
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/logout")
def logout():
    login_session = session_from_cookie()
    if login_session is not None:
        db.session.delete(login_session)
        db.session.commit()

    response = jsonify({"message": "Logged out."})
    response.delete_cookie(
        SESSION_COOKIE,
        httponly=True,
        samesite="Lax",
        secure=SECURE_COOKIE,
    )
    return response


@app.post("/documents")
def upload_document():
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    if request.headers.get("X-TrustVault-Upload") != "1":
        return {"error": "Upload header required."}, 400

    uploaded_file = request.files.get("file")
    if uploaded_file is None:
        return {"error": "Choose a PDF file."}, 400

    filename = secure_filename(uploaded_file.filename or "")
    if len(filename) > 255 or not filename.lower().endswith(".pdf"):
        return {"error": "Choose a PDF with a valid filename."}, 400

    content = uploaded_file.stream.read(MAX_PDF_SIZE + 1)
    if len(content) > MAX_PDF_SIZE:
        return {"error": "PDF must be 5 MB or smaller."}, 413

    if not content.startswith(b"%PDF-"):
        return {"error": "The file must have a PDF header."}, 400

    document = Document(owner_id=user_id, filename=filename, content=content)
    db.session.add(document)
    db.session.flush()
    document_id = document.id

    append_audit(actor_id=user_id, action="upload", document_id=document_id)
    db.session.commit()

    return {"id": document_id, "filename": filename}, 201


@app.get("/documents/<int:document_id>/download")
def download_document(document_id):
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    document = db.session.get(Document, document_id)
    if document is None or document.deleted_at is not None:
        return {"error": "Document not found."}, 404

    if document.owner_id != user_id:
        access = db.session.get(DocumentPermission, (document_id, user_id))
        if access is None or access.permission != "download":
            return {"error": "Document not found."}, 404

    response = send_file(
        BytesIO(document.content),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=document.filename,
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"

    if request.method == "GET":
        append_audit(actor_id=user_id, action="download", document_id=document_id)
        db.session.commit()

    return response


@app.get("/documents/<int:document_id>/permissions")
def list_document_permissions(document_id):
    owner_id = current_user_id()
    if owner_id is None:
        return {"error": "Login required."}, 401

    rows = db.session.execute(
        db.select(User.email, DocumentPermission.permission)
        .select_from(Document)
        .outerjoin(DocumentPermission, DocumentPermission.document_id == Document.id)
        .outerjoin(User, User.id == DocumentPermission.user_id)
        .where(
            Document.id == document_id,
            Document.owner_id == owner_id,
            Document.deleted_at.is_(None),
        )
        .order_by(User.email)
    ).all()
    if not rows:
        return {"error": "Document not found."}, 404

    response = jsonify({
        "recipients": [
            {"email": email, "permission": permission}
            for email, permission in rows
            if email is not None
        ]
    })
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/documents/<int:document_id>/share")
def share_document(document_id):
    owner_id = current_user_id()
    if owner_id is None:
        return {"error": "Login required."}, 401

    if not request.is_json:
        return {"error": "Use Content-Type application/json."}, 415

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"error": "Send email and permission as JSON."}, 400

    email = data.get("email")
    permission = data.get("permission")
    if not isinstance(email, str) or not email.strip():
        return {"error": "Recipient email is required."}, 400

    email = email.strip().lower()
    if len(email) > 254:
        return {"error": "Enter a valid recipient email."}, 400

    if permission not in ("view", "download"):
        return {"error": "Permission must be view or download."}, 400

    document = db.session.scalar(
        db.select(Document)
        .where(
            Document.id == document_id,
            Document.owner_id == owner_id,
            Document.deleted_at.is_(None),
        )
        .with_for_update()
    )
    if document is None:
        return {"error": "Document not found."}, 404

    recipient = db.session.scalar(db.select(User).where(User.email == email))
    if recipient is None:
        return {"error": "Recipient account not found."}, 404
    if recipient.id == owner_id:
        return {"error": "You already own this document."}, 400

    access = db.session.get(DocumentPermission, (document_id, recipient.id))
    if access is None:
        db.session.add(
            DocumentPermission(
                document_id=document_id,
                user_id=recipient.id,
                permission=permission,
            )
        )
    else:
        access.permission = permission

    append_audit(actor_id=owner_id, action="share", document_id=document_id)
    db.session.commit()

    return {
        "document_id": document_id,
        "shared_with": email,
        "permission": permission,
    }, 200


@app.get("/documents/<int:document_id>/preview")
def preview_document(document_id):
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    document = db.session.get(Document, document_id)
    if document is None or document.deleted_at is not None:
        return {"error": "Document not found."}, 404

    if document.owner_id != user_id:
        access = db.session.get(DocumentPermission, (document_id, user_id))
        if access is None or access.permission not in ("view", "download"):
            return {"error": "Document not found."}, 404

    try:
        page_number = int(request.args.get("page", "1"))
    except ValueError:
        return {"error": "Page must be a positive number."}, 400

    if page_number < 1:
        return {"error": "Page must be a positive number."}, 400

    try:
        with pymupdf.open(stream=document.content, filetype="pdf") as pdf:
            if pdf.needs_pass:
                return {"error": "Password-protected PDFs cannot be previewed."}, 422
            if page_number > pdf.page_count:
                return {"error": "Page not found."}, 404

            page = pdf.load_page(page_number - 1)
            longest_side = max(page.rect.width, page.rect.height, 1)
            scale = min(1.5, 1600 / longest_side)
            image = page.get_pixmap(
                matrix=pymupdf.Matrix(scale, scale),
                alpha=False,
            ).tobytes("png")
    except (RuntimeError, ValueError):
        return {"error": "This PDF could not be previewed."}, 422

    response = send_file(BytesIO(image), mimetype="image/png", conditional=False)
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"

    if request.method == "GET":
        append_audit(actor_id=user_id, action="view", document_id=document_id)
        db.session.commit()

    return response


@app.post("/documents/<int:document_id>/revoke")
def revoke_document_access(document_id):
    owner_id = current_user_id()
    if owner_id is None:
        return {"error": "Login required."}, 401

    if not request.is_json:
        return {"error": "Use Content-Type application/json."}, 415

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"error": "Send the recipient email as JSON."}, 400

    email = data.get("email")
    if not isinstance(email, str) or not email.strip() or len(email.strip()) > 254:
        return {"error": "Enter a valid recipient email."}, 400

    email = email.strip().lower()
    document = db.session.scalar(
        db.select(Document)
        .where(
            Document.id == document_id,
            Document.owner_id == owner_id,
            Document.deleted_at.is_(None),
        )
        .with_for_update()
    )
    if document is None:
        return {"error": "Document not found."}, 404

    recipient = db.session.scalar(db.select(User).where(User.email == email))
    if recipient is None:
        return {"error": "No active share for this recipient."}, 404

    access = db.session.get(DocumentPermission, (document_id, recipient.id))
    if access is None:
        return {"error": "No active share for this recipient."}, 404

    db.session.delete(access)
    append_audit(actor_id=owner_id, action="revoke", document_id=document_id)
    db.session.commit()

    return {
        "document_id": document_id,
        "revoked_from": email,
        "message": "Access revoked.",
    }, 200


@app.get("/documents")
def list_documents():
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    owned = db.session.execute(
        db.select(Document.id, Document.filename)
        .where(Document.owner_id == user_id, Document.deleted_at.is_(None))
        .order_by(Document.id.desc())
    ).mappings().all()

    shared = db.session.execute(
        db.select(Document.id, Document.filename, DocumentPermission.permission)
        .join(DocumentPermission, DocumentPermission.document_id == Document.id)
        .where(DocumentPermission.user_id == user_id, Document.deleted_at.is_(None))
        .order_by(Document.id.desc())
    ).mappings().all()

    response = jsonify({
        "owned": [dict(row) for row in owned],
        "shared_with_me": [dict(row) for row in shared],
    })
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.get("/")
def home():
    frontend_dir = Path(__file__).resolve().parent.parent / "frontend"
    return send_from_directory(frontend_dir, "index.html")


@app.get("/documents/<int:document_id>/audit")
def document_audit(document_id):
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    user = db.session.get(User, user_id)
    if user is None:
        return {"error": "Login required."}, 401

    document = db.session.get(Document, document_id)
    if document is None or (document.owner_id != user_id and user.role != "admin"):
        return {"error": "Document not found."}, 404

    entries = db.session.execute(
        db.select(
            AuditLog.id,
            AuditLog.actor_id,
            User.email.label("actor_email"),
            AuditLog.action,
            AuditLog.created_at,
        )
        .join(User, User.id == AuditLog.actor_id)
        .where(AuditLog.document_id == document_id)
        .order_by(AuditLog.id.desc())
    ).mappings().all()

    response = jsonify({
        "document_id": document_id,
        "filename": document.filename,
        "entries": [
            {
                "id": entry["id"],
                "actor_id": entry["actor_id"],
                "actor_email": entry["actor_email"],
                "action": entry["action"],
                "created_at": entry["created_at"].isoformat(),
            }
            for entry in entries
        ],
    })
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.delete("/documents/<int:document_id>")
def delete_document(document_id):
    user_id = current_user_id()
    if user_id is None:
        return {"error": "Login required."}, 401

    user = db.session.get(User, user_id)
    if user is None:
        return {"error": "Login required."}, 401

    query = db.select(Document).where(
        Document.id == document_id,
        Document.deleted_at.is_(None),
    )
    if user.role != "admin":
        query = query.where(Document.owner_id == user_id)

    document = db.session.scalar(query.with_for_update())
    if document is None:
        return {"error": "Document not found."}, 404

    document.deleted_at = datetime.now(timezone.utc)
    append_audit(actor_id=user_id, action="delete", document_id=document_id)
    db.session.commit()

    return {"document_id": document_id, "message": "Document deleted."}, 200


def audit_key():
    try:
        key = bytes.fromhex(os.environ["AUDIT_HMAC_KEY"])
    except (KeyError, ValueError):
        raise RuntimeError("Set AUDIT_HMAC_KEY to a 64-character hex key.") from None
    if len(key) != 32:
        raise RuntimeError("Set AUDIT_HMAC_KEY to a 64-character hex key.")
    return key


def audit_digest(key, position, previous_hash, actor_id, action, document_id, created_at):
    timestamp = created_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    payload = json.dumps(
        [1, position, previous_hash, actor_id, action, document_id, timestamp],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hmac.new(key, payload, "sha256").hexdigest()


def append_audit(actor_id, action, document_id=None):
    state = db.session.get(AuditChainState, 1, with_for_update=True)
    if state is None:
        raise RuntimeError("Audit chain has not been initialized.")

    position = state.last_position + 1
    previous_hash = state.last_hash
    created_at = datetime.now(timezone.utc)
    digest = audit_digest(
        audit_key(), position, previous_hash, actor_id, action, document_id, created_at
    )
    db.session.add(
        AuditLog(
            actor_id=actor_id,
            action=action,
            document_id=document_id,
            created_at=created_at,
            chain_position=position,
            previous_hash=previous_hash,
            entry_hash=digest,
        )
    )
    state.last_position = position
    state.last_hash = digest


@app.cli.command("verify-audit")
@click.option("--checkpoint", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--save-checkpoint", type=click.Path(dir_okay=False, path_type=Path))
def verify_audit(checkpoint, save_checkpoint):
    """Verify the audit chain and optionally check or export an independent anchor."""
    trusted = None
    try:
        key = audit_key()
        if checkpoint is not None:
            trusted = json.loads(checkpoint.read_text(encoding="utf-8"))
            if (
                type(trusted["position"]) is not int
                or trusted["position"] < 0
                or not isinstance(trusted["hash"], str)
                or len(bytes.fromhex(trusted["hash"])) != 32
                or len(trusted["hash"]) != 64
            ):
                raise ValueError("Invalid checkpoint values.")
    except (KeyError, TypeError, ValueError, OSError, RuntimeError) as error:
        raise click.ClickException(str(error)) from error

    position, previous_hash = 0, "0" * 64
    anchored = trusted is None or trusted == {"position": 0, "hash": previous_hash}
    with db.engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        state = conn.execute(db.select(AuditChainState.__table__)).mappings().one_or_none()
        rows = conn.execution_options(yield_per=500).execute(
            db.select(AuditLog.__table__).order_by(AuditLog.chain_position)
        ).mappings()

        for row in rows:
            position += 1
            if row["chain_position"] != position or row["previous_hash"] != previous_hash:
                raise click.ClickException(f"Broken audit link at position {position}.")
            expected = audit_digest(
                key, position, previous_hash, row["actor_id"], row["action"],
                row["document_id"], row["created_at"],
            )
            if not hmac.compare_digest(expected, row["entry_hash"]):
                raise click.ClickException(f"Audit HMAC mismatch at position {position}.")
            previous_hash = expected
            if trusted is not None and trusted["position"] == position:
                anchored = hmac.compare_digest(expected, trusted["hash"])

        if state is None or (state["last_position"], state["last_hash"]) != (position, previous_hash):
            raise click.ClickException("Audit chain does not match the database head.")
        if not anchored:
            raise click.ClickException("Audit chain does not match the trusted checkpoint.")

    if save_checkpoint is not None:
        try:
            with save_checkpoint.open("x", encoding="utf-8") as stream:
                json.dump({"position": position, "hash": previous_hash}, stream)
                stream.write("\n")
        except OSError as error:
            raise click.ClickException(str(error)) from error
    click.echo(f"PASS: verified {position} audit entries.")
