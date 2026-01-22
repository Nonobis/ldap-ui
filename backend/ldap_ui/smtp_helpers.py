"""
SMTP email sending helpers for password reset functionality.
"""

import logging
from email.message import EmailMessage
from typing import Optional

import aiosmtplib

from . import settings

logger = logging.getLogger(__name__)


async def send_password_reset_email(
    to_email: str, reset_token: str, base_url: str
) -> None:
    """
    Send a password reset email with a token link.
    
    Args:
        to_email: Recipient email address
        reset_token: Password reset token
        base_url: Base URL of the application (for constructing the reset link)
    """
    if not settings.SMTP_HOST or not settings.SMTP_FROM:
        raise ValueError("SMTP configuration is incomplete. SMTP_HOST and SMTP_FROM are required.")
    
    reset_link = f"{base_url}/reset-password?token={reset_token}"
    
    message = EmailMessage()
    message["From"] = (
        f"{settings.SMTP_FROM_NAME} <{settings.SMTP_FROM}>"
        if settings.SMTP_FROM_NAME
        else settings.SMTP_FROM
    )
    message["To"] = to_email
    message["Subject"] = "Password Reset Request"
    
    body = f"""You have requested to reset your password.

Click on the following link to reset your password:
{reset_link}

This link will expire in {settings.RESET_TOKEN_EXPIRY_HOURS} hours.

If you did not request this password reset, please ignore this email.
"""
    message.set_content(body)
    
    try:
        await aiosmtplib.send(
            message,
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            username=settings.SMTP_USER,
            password=settings.SMTP_PASSWORD,
            use_tls=settings.SMTP_USE_TLS,
        )
        logger.info(f"Password reset email sent to {to_email}")
    except Exception as e:
        logger.error(f"Failed to send password reset email to {to_email}: {e}")
        raise
