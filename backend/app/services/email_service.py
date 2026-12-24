from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage as MimeEmailMessage
from email.utils import formataddr
import html
import logging
import smtplib
import threading
from typing import List, Optional
from urllib.parse import quote

from app.core.config import Settings, settings

logger = logging.getLogger("etasp.email")


class EmailDeliveryError(RuntimeError):
    """Raised when transactional email delivery fails safely without leaking credentials."""


@dataclass
class EmailMessage:
    to_email: str
    subject: str
    text_body: str
    html_body: str
    template_type: str
    sent_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class InMemoryEmailOutbox:
    """Thread-safe in-memory email sink for local development and automated tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._messages: List[EmailMessage] = []

    def send(self, message: EmailMessage) -> None:
        with self._lock:
            self._messages.append(message)

    def list_messages(self, to_email: Optional[str] = None) -> List[EmailMessage]:
        with self._lock:
            if not to_email:
                return list(self._messages)
            target = to_email.strip().lower()
            return [m for m in self._messages if m.to_email.lower() == target]

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()


class SMTPEmailSender:
    """Transactional SMTP email sender supporting STARTTLS and SSL without logging secrets."""

    def __init__(self, cfg: Settings) -> None:
        self.host = cfg.SMTP_HOST.strip()
        self.port = cfg.SMTP_PORT
        self.username = cfg.SMTP_USERNAME
        self.password = cfg.SMTP_PASSWORD
        self.from_email = cfg.SMTP_FROM_EMAIL
        self.from_name = cfg.SMTP_FROM_NAME
        self.use_tls = cfg.SMTP_USE_TLS
        self.use_ssl = cfg.SMTP_USE_SSL
        self.timeout_seconds = cfg.SMTP_TIMEOUT_SECONDS

    def send(self, message: EmailMessage) -> None:
        if not self.host:
            raise EmailDeliveryError("SMTP_HOST is not configured for SMTP email delivery.")
        if self.use_tls and self.use_ssl:
            raise EmailDeliveryError("SMTP_USE_TLS and SMTP_USE_SSL cannot both be enabled simultaneously.")

        mime = MimeEmailMessage()
        mime["Subject"] = message.subject
        mime["From"] = formataddr((self.from_name, self.from_email))
        mime["To"] = message.to_email
        mime.set_content(message.text_body)
        mime.add_alternative(message.html_body, subtype="html")

        try:
            if self.use_ssl:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout_seconds) as client:
                    if self.username and self.password:
                        client.login(self.username, self.password)
                    client.send_message(mime)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds) as client:
                    client.ehlo()
                    if self.use_tls:
                        client.starttls()
                        client.ehlo()
                    if self.username and self.password:
                        client.login(self.username, self.password)
                    client.send_message(mime)
        except Exception as exc:
            logger.error(
                "SMTP delivery failed for template=%s target=%s:%d (%s).",
                message.template_type,
                self.host,
                self.port,
                type(exc).__name__,
            )
            raise EmailDeliveryError(f"Email delivery failed ({type(exc).__name__}).") from None


class EmailService:
    """Routes enterprise auth emails to either the in-memory outbox or SMTP backend."""

    def __init__(
        self,
        *,
        backend: str = "memory",
        frontend_base_url: str = "http://localhost:5173",
        verify_expire_hours: int = 24,
        invite_expire_hours: int = 48,
        reset_expire_minutes: int = 30,
        outbox: Optional[InMemoryEmailOutbox] = None,
        smtp_sender: Optional[SMTPEmailSender] = None,
    ) -> None:
        self.backend = (backend or "memory").strip().lower()
        self.frontend_base_url = frontend_base_url.rstrip("/")
        self.verify_expire_hours = verify_expire_hours
        self.invite_expire_hours = invite_expire_hours
        self.reset_expire_minutes = reset_expire_minutes
        self.outbox = outbox or InMemoryEmailOutbox()
        self.smtp_sender = smtp_sender

    @classmethod
    def from_settings(cls, cfg: Settings) -> "EmailService":
        return cls(
            backend=cfg.EMAIL_BACKEND,
            frontend_base_url=cfg.FRONTEND_BASE_URL,
            verify_expire_hours=cfg.EMAIL_VERIFY_TOKEN_EXPIRE_HOURS,
            invite_expire_hours=cfg.INVITE_TOKEN_EXPIRE_HOURS,
            reset_expire_minutes=cfg.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES,
            smtp_sender=SMTPEmailSender(cfg),
        )

    def _build_link(self, route: str, token: str) -> str:
        clean_route = route if route.startswith("/") else f"/{route}"
        return f"{self.frontend_base_url}{clean_route}?token={quote(token, safe='')}"

    def _deliver(self, message: EmailMessage) -> None:
        domain = message.to_email.rsplit("@", 1)[-1] if "@" in message.to_email else "unknown"
        if self.backend == "smtp":
            if self.smtp_sender is None:
                raise EmailDeliveryError("SMTP backend selected without an SMTP sender.")
            self.smtp_sender.send(message)
        else:
            self.outbox.send(message)
        logger.info("Dispatched %s email to domain=%s via backend=%s.", message.template_type, domain, self.backend)

    def _send_action_email(
        self,
        *,
        to_email: str,
        subject: str,
        template_type: str,
        greeting_name: str,
        intro_line: str,
        cta_label: str,
        action_url: str,
        expiry_note: str,
    ) -> EmailMessage:
        safe_name = html.escape(greeting_name)
        safe_intro = html.escape(intro_line)
        safe_cta = html.escape(cta_label)
        safe_url = html.escape(action_url, quote=True)
        safe_expiry = html.escape(expiry_note)

        text_body = (
            f"Hello {greeting_name},\n\n"
            f"{intro_line}\n\n"
            f"{cta_label}: {action_url}\n\n"
            f"{expiry_note}\n"
        )
        html_body = (
            f"<p>Hello {safe_name},</p>"
            f"<p>{safe_intro}</p>"
            f"<p><a href=\"{safe_url}\">{safe_cta}</a></p>"
            f"<p>{safe_expiry}</p>"
        )
        msg = EmailMessage(
            to_email=to_email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            template_type=template_type,
        )
        self._deliver(msg)
        return msg

    def send_verification_email(self, *, to_email: str, username: str, token: str) -> EmailMessage:
        url = self._build_link("/verify-email", token)
        return self._send_action_email(
            to_email=to_email,
            subject="Verify your ETASP employee email address",
            template_type="email_verification",
            greeting_name=username,
            intro_line=(
                "Your ETASP account registration was received. Verify your company email address "
                "to submit your account for Administrator approval."
            ),
            cta_label="Verify Email Address",
            action_url=url,
            expiry_note=f"This verification link expires in {self.verify_expire_hours} hours and can be used once.",
        )

    def send_invitation_email(
        self,
        *,
        to_email: str,
        username: str,
        role_name: str,
        token: str,
        invited_by: str,
    ) -> EmailMessage:
        url = self._build_link("/accept-invite", token)
        return self._send_action_email(
            to_email=to_email,
            subject="You are invited to ETASP",
            template_type="user_invitation",
            greeting_name=username,
            intro_line=(
                f"Administrator '{invited_by}' invited you to join ETASP with the '{role_name}' role. "
                "Use the link below to set your password and activate your account."
            ),
            cta_label="Accept Invitation & Set Password",
            action_url=url,
            expiry_note=f"This invitation link expires in {self.invite_expire_hours} hours and can be used once.",
        )

    def send_password_reset_email(self, *, to_email: str, username: str, token: str) -> EmailMessage:
        url = self._build_link("/reset-password", token)
        return self._send_action_email(
            to_email=to_email,
            subject="Reset your ETASP password",
            template_type="password_reset",
            greeting_name=username,
            intro_line="A password reset was requested for your ETASP account.",
            cta_label="Reset Password",
            action_url=url,
            expiry_note=(
                f"This reset link expires in {self.reset_expire_minutes} minutes. "
                "If you did not request this, you can safely ignore this message."
            ),
        )

    def send_account_status_email(
        self,
        *,
        to_email: str,
        username: str,
        status_label: str,
        reason: Optional[str] = None,
    ) -> EmailMessage:
        detail = f" Reason: {reason}" if reason else ""
        text_body = (
            f"Hello {username},\n\n"
            f"Your ETASP account status has been updated to: {status_label}.{detail}\n"
        )
        safe_reason = f"<p>Reason: {html.escape(reason)}</p>" if reason else ""
        html_body = (
            f"<p>Hello {html.escape(username)},</p>"
            f"<p>Your ETASP account status has been updated to: <strong>{html.escape(status_label)}</strong>.</p>"
            f"{safe_reason}"
        )
        msg = EmailMessage(
            to_email=to_email,
            subject=f"ETASP account status update: {status_label}",
            text_body=text_body,
            html_body=html_body,
            template_type="account_status",
        )
        self._deliver(msg)
        return msg

    def send_password_changed_email(
        self,
        *,
        to_email: str,
        username: str,
        changed_at: Optional[datetime] = None,
    ) -> EmailMessage:
        ts_value = changed_at or datetime.now(timezone.utc)
        if ts_value.tzinfo is None:
            ts_value = ts_value.replace(tzinfo=timezone.utc)
        timestamp = ts_value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        text_body = (
            f"Hello {username},\n\n"
            f"This is a confirmation that the password for your ETASP account ('{username}') "
            f"was changed on {timestamp}. All active sessions were revoked and fresh sign-in is required.\n\n"
            "If you did NOT make this change, contact your ETASP Administrator immediately to "
            "secure your account.\n"
        )
        safe_name = html.escape(username)
        safe_ts = html.escape(timestamp)
        html_body = (
            f"<p>Hello {safe_name},</p>"
            f"<p>This is a confirmation that the password for your ETASP account "
            f"(<strong>{safe_name}</strong>) was changed on <strong>{safe_ts}</strong>. "
            "All active sessions were revoked and fresh sign-in is required.</p>"
            "<p>If you did <strong>not</strong> make this change, contact your ETASP Administrator "
            "immediately to secure your account.</p>"
        )
        msg = EmailMessage(
            to_email=to_email,
            subject="Security Alert: Your ETASP password was changed",
            text_body=text_body,
            html_body=html_body,
            template_type="password_changed",
        )
        self._deliver(msg)
        return msg


email_service = EmailService.from_settings(settings)
