"""
Rate limiting middleware and decorators.

Implements rate limiting based on client IP addresses to prevent brute force attacks.
"""

import time
from collections import defaultdict
from functools import wraps
from http import HTTPStatus
from typing import Callable

from fastapi import HTTPException, Request, Response

from . import settings

# In-memory rate limit storage
# Format: {ip: [(timestamp1, timestamp2, ...), ...]}
_rate_limit_data: dict[str, list[float]] = defaultdict(list)


def get_client_ip(request: Request) -> str:
    """Extract client IP from request, handling proxies."""
    # Check for forwarded headers first
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()
    
    # Fallback to direct client
    if request.client:
        return request.client.host
    
    return "unknown"


def _cleanup_old_entries(ip: str, window_seconds: int) -> None:
    """Remove entries outside the time window for an IP."""
    current_time = time.time()
    cutoff = current_time - window_seconds
    _rate_limit_data[ip] = [
        ts for ts in _rate_limit_data[ip] if ts > cutoff
    ]


def check_rate_limit(
    ip: str, max_requests: int, window_seconds: int
) -> tuple[bool, int, int]:
    """
    Check if an IP has exceeded the rate limit.
    
    Returns:
        (is_allowed, remaining, reset_time)
    """
    _cleanup_old_entries(ip, window_seconds)
    
    current_count = len(_rate_limit_data[ip])
    is_allowed = current_count < max_requests
    
    if is_allowed:
        _rate_limit_data[ip].append(time.time())
    
    remaining = max(0, max_requests - current_count - (1 if is_allowed else 0))
    reset_time = int(time.time() + window_seconds)
    
    return is_allowed, remaining, reset_time


def rate_limit(max_requests: int, window_minutes: int):
    """
    Decorator to apply rate limiting to an endpoint.
    
    Args:
        max_requests: Maximum number of requests allowed
        window_minutes: Time window in minutes
    """
    window_seconds = window_minutes * 60
    
    def decorator(func: Callable):
        @wraps(func)
        async def wrapper(request: Request, *args, **kwargs):
            ip = get_client_ip(request)
            is_allowed, remaining, reset_time = check_rate_limit(
                ip, max_requests, window_seconds
            )
            
            # Store rate limit values in request state for use by endpoint
            # This ensures consistent values even if concurrent requests arrive
            request.state.rate_limit_remaining = remaining
            request.state.rate_limit_reset_time = reset_time
            request.state.rate_limit_max_requests = max_requests
            
            if not is_allowed:
                response = Response(
                    status_code=HTTPStatus.TOO_MANY_REQUESTS,
                    content='{"detail": ["Too many requests. Please try again later."]}',
                    media_type="application/json",
                )
                response.headers["X-RateLimit-Limit"] = str(max_requests)
                response.headers["X-RateLimit-Remaining"] = "0"
                response.headers["X-RateLimit-Reset"] = str(reset_time)
                raise HTTPException(
                    status_code=HTTPStatus.TOO_MANY_REQUESTS,
                    detail="Too many requests. Please try again later.",
                )
            
            # Call the actual endpoint
            result = await func(request, *args, **kwargs)
            
            # Add rate limit headers to response using the values calculated at the start
            # This ensures consistency even if concurrent requests modified the data
            if isinstance(result, Response):
                result.headers["X-RateLimit-Limit"] = str(max_requests)
                result.headers["X-RateLimit-Remaining"] = str(remaining)
                result.headers["X-RateLimit-Reset"] = str(reset_time)
            else:
                # If it's a JSON response, we need to wrap it
                # For now, we'll handle this in the endpoint itself
                pass
            
            return result
        
        return wrapper
    
    return decorator


def add_rate_limit_headers(response: Response, max_requests: int, remaining: int, reset_time: int) -> None:
    """Add rate limit headers to a response."""
    response.headers["X-RateLimit-Limit"] = str(max_requests)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    response.headers["X-RateLimit-Reset"] = str(reset_time)
