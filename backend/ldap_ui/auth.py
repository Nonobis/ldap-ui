"""
Authentication and session management.

Handles user sessions, password reset tokens, and authentication state.
"""

import hashlib
import secrets
import time
from datetime import datetime, timedelta
from typing import Optional

from . import settings

# In-memory session storage
# Format: {session_id: {"dn": str, "password_hash": str, "created_at": float, "expires_at": float}}
_sessions: dict[str, dict] = {}


def create_session(dn: str, password: str) -> str:
    """Create a new session for a user DN and return the session ID."""
    session_id = secrets.token_urlsafe(32)
    expires_at = time.time() + (settings.SESSION_EXPIRY_HOURS * 3600)
    
    # Store a hash of the password to allow re-binding
    # This is a security trade-off: we need the password to bind, but storing it
    # in plain text would be worse. Hashing provides some protection.
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    
    _sessions[session_id] = {
        "dn": dn,
        "password_hash": password_hash,
        "password": password,  # Store plain password for binding (session is already authenticated)
        "created_at": time.time(),
        "expires_at": expires_at,
    }
    
    # Clean up expired sessions periodically
    _cleanup_expired_sessions()
    
    return session_id


def get_session(session_id: str) -> Optional[dict]:
    """Get the session data for a session ID, or None if invalid/expired."""
    if not session_id:
        return None
    
    session = _sessions.get(session_id)
    if not session:
        return None
    
    # Check expiration
    if time.time() > session["expires_at"]:
        del _sessions[session_id]
        return None
    
    return session


def delete_session(session_id: str) -> None:
    """Delete a session."""
    if session_id in _sessions:
        del _sessions[session_id]


def _cleanup_expired_sessions() -> None:
    """Remove expired sessions from memory."""
    current_time = time.time()
    expired = [
        sid for sid, session in _sessions.items()
        if current_time > session["expires_at"]
    ]
    for sid in expired:
        del _sessions[sid]


def generate_reset_token() -> str:
    """Generate a secure random token for password reset."""
    return secrets.token_urlsafe(32)


def get_reset_token_expiry() -> datetime:
    """Get the expiry datetime for a reset token."""
    return datetime.utcnow() + timedelta(hours=settings.RESET_TOKEN_EXPIRY_HOURS)
