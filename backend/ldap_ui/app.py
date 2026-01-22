"""
Simplistic ReST proxy for LDAP access.

Authentication supports:
- Hard-wired credentials (demo mode via BIND_DN)
- Session-based authentication (cookies)

The backend re-connects to the directory on every request.
Sessions are stored in memory.
"""

import logging
from http import HTTPStatus

from fastapi import FastAPI, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import os
from ldap import (  # type: ignore
    ALREADY_EXISTS,  # type: ignore
    INSUFFICIENT_ACCESS,  # type: ignore
    INVALID_CREDENTIALS,  # type: ignore
    NO_SUCH_OBJECT,  # type: ignore
    OBJECT_CLASS_VIOLATION,  # type: ignore
    UNWILLING_TO_PERFORM,  # type: ignore  # type: ignore
    LDAPError,  # type: ignore
)

from . import __version__, ldap_api, settings

# Main ASGI entry

app = FastAPI(debug=settings.DEBUG, title="LDAP UI", version=__version__)
app.include_router(ldap_api.api)

# Serve static files (JS, CSS, images, etc.)
# Mount assets from the statics/assets directory.
#
# NOTE: `importlib.resources.files()` returns a Traversable, which is not always a
# real filesystem path (e.g. zipped packages). We therefore use `as_file()` to
# obtain a concrete path and keep the context alive until shutdown.
try:
    import importlib.resources as pkg_resources

    _assets_traversable = pkg_resources.files("ldap_ui").joinpath("statics", "assets")
    _assets_ctx = pkg_resources.as_file(_assets_traversable)
    assets_dir = str(_assets_ctx.__enter__())
    app.state._assets_ctx = _assets_ctx

    if os.path.exists(assets_dir):
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")
        logging.info(f"Mounted assets from: {assets_dir}")
    else:
        logging.warning(f"Assets directory not found: {assets_dir}")
except Exception as e:
    logging.warning(f"Could not mount assets: {e}")


@app.on_event("shutdown")
async def _cleanup_resource_contexts() -> None:
    "Clean up resource contexts created by importlib.resources.as_file()."
    ctx = getattr(app.state, "_assets_ctx", None)
    if ctx is not None:
        try:
            ctx.__exit__(None, None, None)
        except Exception:
            pass

# SPA catch-all: serve index.html for all non-API routes
# This must be defined last so API and static routes are matched first
@app.get("/{full_path:path}")
async def serve_spa(request: Request, full_path: str):
    """
    Serve the SPA index.html for all routes that are not API routes or static files.
    This allows Vue Router to handle client-side routing.
    """
    # Don't serve index.html for API routes (shouldn't reach here, but just in case)
    if full_path.startswith("api/"):
        return JSONResponse(
            {"detail": "Not found"},
            status_code=HTTPStatus.NOT_FOUND
        )
    
    # Don't serve index.html for assets (shouldn't reach here, but just in case)
    if full_path.startswith("assets/"):
        return JSONResponse(
            {"detail": "Not found"},
            status_code=HTTPStatus.NOT_FOUND
        )
    
    # Serve index.html for all other routes (SPA routing)
    # Read the file content within the context manager to avoid issues with
    # temporary files being deleted before FileResponse can read them.
    try:
        import importlib.resources as pkg_resources
        index_path = pkg_resources.files("ldap_ui").joinpath("statics", "index.html")
        with pkg_resources.as_file(index_path) as path:
            # Read the entire file content while the context is still open
            with open(str(path), "rb") as f:
                content = f.read()
        # Return response with content read into memory (context already closed)
        return Response(content=content, media_type="text/html")
    except Exception as e:
        # Fallback if package resources don't work
        logging.error(f"Failed to serve index.html: {e}")
        return JSONResponse(
            {"detail": "Frontend not found. Please build the frontend."},
            status_code=HTTPStatus.NOT_FOUND
        )

app.add_middleware(GZipMiddleware, minimum_size=1000, compresslevel=5)


@app.middleware("http")
async def cache_buster(request: Request, call_next) -> Response:
    "Forbid caching of API responses"
    response = await call_next(request)
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


# API error handling

LDAP_ERROR_TO_STATUS = {
    ALREADY_EXISTS: HTTPStatus.CONFLICT,
    INSUFFICIENT_ACCESS: HTTPStatus.FORBIDDEN,
    INVALID_CREDENTIALS: HTTPStatus.UNAUTHORIZED,
    NO_SUCH_OBJECT: HTTPStatus.NOT_FOUND,
    OBJECT_CLASS_VIOLATION: HTTPStatus.BAD_REQUEST,
    UNWILLING_TO_PERFORM: HTTPStatus.FORBIDDEN,
}


@app.exception_handler(LDAPError)
def handle_ldap_error(request: Request, exc: LDAPError) -> Response:
    "General handler for LDAP errors"

    exc_type = type(exc)
    if exc_type is UNWILLING_TO_PERFORM:
        logging.critical("Need BIND_DN or BIND_PATTERN to authenticate")

    if exc_type is INVALID_CREDENTIALS:
        # Don't send WWW-Authenticate header for session-based auth
        # This prevents browser authentication popups and allows the login page to be shown
        return Response(
            status_code=HTTPStatus.UNAUTHORIZED,
        )

    if exc_type not in LDAP_ERROR_TO_STATUS:
        # Unknown error --> log it since FastApi won't do it for us
        logging.exception("Error in %s %s:", request.method, request.url, exc_info=exc)

    cause = exc.args[0] if exc.args else {}
    desc = cause.get("desc", "LDAP error").capitalize()
    msg = f"{desc}" if "info" not in cause else f"{desc}: {cause['info'].capitalize()}"
    return JSONResponse(
        {"detail": [msg]},
        status_code=LDAP_ERROR_TO_STATUS.get(
            exc_type, HTTPStatus.INTERNAL_SERVER_ERROR
        ),
    )
