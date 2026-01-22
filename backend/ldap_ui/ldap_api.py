"""
ReST endpoints for LDAP access.

Directory operations are exposed to the frontend
by a hand-knit ReST API, responses are usually converted to JSON.

Asynchronous LDAP operations are used as much as possible.
"""

import base64
import io
import time
from datetime import datetime
from enum import Enum
from http import HTTPStatus
from typing import Annotated, AsyncGenerator, cast

import ldif
from fastapi import (
    APIRouter,
    Body,
    Cookie,
    Depends,
    File,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import PlainTextResponse
from ldap import (
    INVALID_CREDENTIALS,  # type: ignore
    SCOPE_BASE,  # type: ignore
    SCOPE_ONELEVEL,  # type: ignore
    SCOPE_SUBTREE,  # type: ignore
)
from ldap.filter import escape_filter_chars  # type: ignore
from ldap.ldapobject import LDAPObject
from ldap.modlist import addModlist, modifyModlist
from ldap.schema import SubSchema
from ldap.schema.models import AttributeType, LDAPSyntax

from . import settings
from .auth import create_session, delete_session, get_session
from .entities import (
    AttributeNames,
    Attributes,
    ChangePasswordRequest,
    LoginRequest,
    RequestPasswordResetRequest,
    ResetPasswordRequest,
    Entry,
    Range,
    SearchResult,
    TreeItem,
)
from .rate_limit import add_rate_limit_headers, rate_limit
from .ldap_helpers import (
    WITH_OPERATIONAL_ATTRS,
    LdapEntry,
    anonymous_user_search,
    empty,
    get_entry_by_dn,
    get_schema,
    ldap_connect,
    results,
    unique,
)
from .schema import Schema, frontend_schema

NO_CONTENT = Response(status_code=HTTPStatus.NO_CONTENT)

# Special fields
PHOTOS = ("jpegPhoto", "thumbnailPhoto")
PASSWORDS = ("userPassword",)

# Special syntaxes
OCTET_STRING = "1.3.6.1.4.1.1466.115.121.1.40"
INTEGER = "1.3.6.1.4.1.1466.115.121.1.27"

api = APIRouter(prefix="/api")


async def get_root_dse(connection: LDAPObject):
    "Auto-detect base DN and LDAP schema from root DSE"
    result = await unique(
        connection,
        connection.search(
            "",
            SCOPE_BASE,
            attrlist=WITH_OPERATIONAL_ATTRS,
        ),
    )
    if not settings.BASE_DN:
        base_dns = result.attr("namingContexts")
        assert len(base_dns) == 1, f"No unique base DN: {base_dns}"
        settings.BASE_DN = base_dns[0]

    if not settings.SCHEMA_DN:
        schema_dns = result.attr("subschemaSubentry")
        assert schema_dns, "Cannot determine LDAP schema"
        settings.SCHEMA_DN = schema_dns[0]


async def authenticated(
    request: Request,
    session_id: Annotated[str | None, Cookie()] = None,
) -> AsyncGenerator[LDAPObject, None]:
    "Authenticate against the directory"

    connection = ldap_connect()

    if not settings.BASE_DN or not settings.SCHEMA_DN:
        await get_root_dse(connection)

    # Hard-wired credentials (demo mode - takes precedence)
    # If BIND_DN is set, use it for demo mode (no login required)
    dn = settings.GET_BIND_DN()
    password = settings.GET_BIND_PASSWORD()

    # Session-based authentication (if not in demo mode)
    if not dn and session_id:
        session_data = get_session(session_id)
        if session_data:
            session_dn = session_data["dn"]
            session_password = session_data["password"]

            # Close the initial connection and create a new one for the user
            connection.unbind_s()
            user_connection = ldap_connect()

            if not settings.BASE_DN or not settings.SCHEMA_DN:
                await get_root_dse(user_connection)

            # Bind as the session user with the stored password
            try:
                await empty(
                    user_connection,
                    user_connection.simple_bind(session_dn, session_password),
                )
            except INVALID_CREDENTIALS:
                user_connection.unbind_s()
                raise INVALID_CREDENTIALS(
                    [{"desc": "Session expired or invalid"}]
                )

            yield user_connection
            user_connection.unbind_s()
            return
        else:
            # Session cookie present but no corresponding server-side session:
            # treat as invalid credentials.
            connection.unbind_s()
            raise INVALID_CREDENTIALS(
                [{"desc": "Session expired or invalid. Please log in again."}]
            )

    # If no session and no demo mode, require session-based login
    if not dn and not session_id:
        connection.unbind_s()
        raise INVALID_CREDENTIALS(
            [{"desc": "Authentication required. Please log in."}]
        )

    # At this point, only demo mode (BIND_DN/BIND_PASSWORD) is allowed to reach here.
    # Guard against accidental anonymous bind if credentials are missing.
    if not dn or password is None:
        connection.unbind_s()
        raise INVALID_CREDENTIALS(
            [{"desc": "Authentication required. Please log in."}]
        )

    await empty(connection, connection.simple_bind(dn, password))
    yield connection
    connection.unbind_s()


AuthenticatedConnection = Annotated[LDAPObject, Depends(authenticated)]


class Tag(str, Enum):
    EDITING = "Editing"
    MISC = "Misc"
    NAVIGATION = "Navigation"


@api.get(
    "/tree/base",
    tags=[Tag.NAVIGATION],
    operation_id="get_base_entry",
    include_in_schema=False,  # Overlaps with next endpoint
)
async def get_base_entry(connection: AuthenticatedConnection) -> list[TreeItem]:
    "Get the directory base entry"

    assert settings.BASE_DN, "An LDAP base DN is required!"
    result = await unique(
        connection,
        connection.search(
            settings.BASE_DN, SCOPE_BASE, attrlist=WITH_OPERATIONAL_ATTRS
        ),
    )
    return [TreeItem.from_entry(result)]


@api.get("/tree/{basedn:path}", tags=[Tag.NAVIGATION], operation_id="get_tree")
async def get_tree(basedn: str, connection: AuthenticatedConnection) -> list[TreeItem]:
    "List directory entries below a DN"

    return [
        TreeItem.from_entry(entry)
        async for entry in results(
            connection,
            connection.search(basedn, SCOPE_ONELEVEL, attrlist=WITH_OPERATIONAL_ATTRS),
        )
    ]


@api.get("/entry/{dn:path}", tags=[Tag.EDITING], operation_id="get_entry")
async def get_entry(dn: str, connection: AuthenticatedConnection) -> Entry:
    "Retrieve a directory entry by DN"
    return _entry(
        await get_entry_by_dn(connection, dn),
        await get_schema(connection),
    )


def _entry(entry: LdapEntry, schema: SubSchema) -> Entry:
    "Decode an LDAP entry for transmission"

    binary = sorted(
        set(attr for attr in entry.attrs if _is_binary(entry, attr, schema))
    )
    return Entry(
        attrs={
            k: ["*****"]  # 23 suppress userPassword
            if k == "userPassword"
            else [base64.b64encode(val).decode() for val in entry.attrs[k]]
            if k in binary
            else entry.attr(k)
            for k in sorted(entry.attrs)
        },
        dn=entry.dn,
        binary=binary,
        autoFilled=[],
        changed=[],
    )


def _is_binary(entry: LdapEntry, attr: str, schema: SubSchema) -> bool:
    "Guess whether an attribute has binary content"

    # Octet strings are not used consistently in schemata.
    # Try to decode as text and treat as binary on failure
    attr_type = schema.get_obj(AttributeType, attr)
    assert attr_type, f"Attribute '{attr}' not found in schema"
    if not attr_type.syntax or attr_type.syntax == OCTET_STRING:
        try:
            return any(not val.isprintable() for val in entry.attr(attr))
        except UnicodeDecodeError:
            return True

    # Check human-readable flag
    syntax = schema.get_obj(LDAPSyntax, attr_type.syntax)
    assert syntax, f"Syntax '{attr_type.syntax}' not found in schema"
    return syntax.not_human_readable


@api.delete(
    "/entry/{dn:path}",
    status_code=HTTPStatus.NO_CONTENT,
    tags=[Tag.EDITING],
    operation_id="delete_entry",
)
async def delete_entry(dn: str, connection: AuthenticatedConnection) -> None:
    for entry_dn in sorted(
        [
            entry.dn
            async for entry in results(
                connection,
                connection.search(dn, SCOPE_SUBTREE),
            )
        ],
        key=len,
        reverse=True,
    ):
        await empty(connection, connection.delete(entry_dn))


@api.post("/entry/{dn:path}", tags=[Tag.EDITING], operation_id="post_entry")
async def post_entry(
    dn: str, attributes: Attributes, connection: AuthenticatedConnection
) -> AttributeNames:
    entry = await get_entry_by_dn(connection, dn)
    schema = await get_schema(connection)

    expected = {
        attr: _nonempty_byte_strings(attributes, attr)
        for attr in attributes
        if attr not in PASSWORDS
        and (
            attr not in entry.attrs
            or not _is_binary(
                entry, attr, schema
            )  # FIXME Handle binary attributes properly
        )
    }

    actual = {attr: v for attr, v in entry.attrs.items() if attr in expected}
    modlist = modifyModlist(actual, expected)
    if modlist:  # Apply changes and send changed keys back
        await empty(connection, connection.modify(dn, modlist))
    return list(sorted(set(m[1] for m in modlist)))


def _nonempty_byte_strings(attributes: Attributes, attr: str) -> list[bytes]:
    return [s.encode() for s in filter(None, attributes[attr])]


@api.put("/entry/{dn:path}", tags=[Tag.EDITING], operation_id="put_entry")
async def put_entry(
    dn: str, attributes: Attributes, connection: AuthenticatedConnection
) -> AttributeNames:
    modlist = addModlist(
        {
            attr: _nonempty_byte_strings(attributes, attr)
            for attr in attributes
            if attr not in PHOTOS
        }
    )
    if modlist:
        await empty(connection, connection.add(dn, modlist))
    return ["dn"]  # Dummy


@api.post(
    "/rename/{dn:path}",
    status_code=HTTPStatus.NO_CONTENT,
    tags=[Tag.EDITING],
    operation_id="post_rename_entry",
)
async def rename_entry(
    dn: str, rdn: Annotated[str, Body()], connection: AuthenticatedConnection
) -> None:
    "Rename an entry"
    await empty(connection, connection.rename(dn, rdn, delold=0))


@api.get(
    "/blob/{attr}/{index}/{dn:path}",
    tags=[Tag.EDITING],
    operation_id="get_blob",
    include_in_schema=False,  # Not used in UI, images are transferred inline
)
async def get_blob(
    attr: str, index: int, dn: str, connection: AuthenticatedConnection
) -> Response:
    "Retrieve a binary attribute"

    entry = await get_entry_by_dn(connection, dn)

    if attr not in entry.attrs or len(entry.attrs[attr]) <= index:
        raise HTTPException(
            HTTPStatus.NOT_FOUND, f"Attribute {attr} not found for DN {dn}"
        )

    return Response(
        entry.attrs[attr][index],
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{attr}-{index:d}.bin"'},
    )


@api.put(
    "/blob/{attr}/{index}/{dn:path}",
    status_code=HTTPStatus.NO_CONTENT,
    tags=[Tag.EDITING],
    operation_id="put_blob",
)
async def put_blob(
    attr: str,
    index: int,
    dn: str,
    blob: Annotated[UploadFile, File()],
    connection: AuthenticatedConnection,
) -> None:
    "Upload a binary attribute"
    entry = await get_entry_by_dn(connection, dn)
    data = await blob.read(cast(int, blob.size))
    if attr in entry.attrs:
        await empty(
            connection,
            connection.modify(
                dn, [(1, attr, None), (0, attr, entry.attrs[attr] + [data])]
            ),
        )
    else:
        await empty(connection, connection.modify(dn, [(0, attr, [data])]))


@api.delete(
    "/blob/{attr}/{index}/{dn:path}",
    status_code=HTTPStatus.NO_CONTENT,
    tags=[Tag.EDITING],
    operation_id="delete_blob",
)
async def delete_blob(
    attr: str, index: int, dn: str, connection: AuthenticatedConnection
) -> None:
    "Remove a binary attribute"
    entry = await get_entry_by_dn(connection, dn)
    if attr not in entry.attrs or len(entry.attrs[attr]) <= index:
        raise HTTPException(
            HTTPStatus.NOT_FOUND, f"Attribute {attr} not found for DN {dn}"
        )
    await empty(connection, connection.modify(dn, [(1, attr, None)]))
    data = entry.attrs[attr][:index] + entry.attrs[attr][index + 1 :]
    if data:
        await empty(connection, connection.modify(dn, [(0, attr, data)]))


@api.post(
    "/check-password/{dn:path}", tags=[Tag.EDITING], operation_id="post_check_password"
)
async def check_password(
    dn: str, check: Annotated[str, Body()], connection: AuthenticatedConnection
) -> bool:
    "Verify a password"

    try:
        connection.simple_bind_s(dn, check)
        return True
    except INVALID_CREDENTIALS:
        return False


@api.post(
    "/change-password/{dn:path}",
    tags=[Tag.EDITING],
    operation_id="post_change_password",
    status_code=HTTPStatus.NO_CONTENT,
)
async def change_password(
    dn: str, args: ChangePasswordRequest, connection: AuthenticatedConnection
) -> None:
    "Update passwords"
    if args.new1:
        await empty(
            connection,
            connection.passwd(dn, args.old or None, args.new1),
        )
    else:
        await empty(connection, connection.modify(dn, [(1, "userPassword", None)]))


@api.get(
    "/ldif/{dn:path}",
    include_in_schema=False,  # Used as a link target, no API call
)
async def export_ldif(dn: str, connection: AuthenticatedConnection) -> Response:
    "Dump an entry as LDIF"

    out = io.StringIO()
    writer = ldif.LDIFWriter(out)

    async for entry in results(connection, connection.search(dn, SCOPE_SUBTREE)):
        writer.unparse(entry.dn, entry.attrs)

    file_name = dn.split(",")[0].split("=")[1]
    return PlainTextResponse(
        out.getvalue(),
        headers={"Content-Disposition": f'attachment; filename="{file_name}.ldif"'},
    )


class LDIFReader(ldif.LDIFParser):
    def __init__(self, input: bytes, con: LDAPObject):
        ldif.LDIFParser.__init__(self, io.BytesIO(input))
        self.count = 0
        self.con = con

    def handle(self, dn: str, entry: Attributes):
        self.con.add_s(dn, addModlist(entry))
        self.count += 1


@api.post(
    "/ldif",
    tags=[Tag.EDITING],
    operation_id="post_ldif",
    status_code=HTTPStatus.NO_CONTENT,
)
async def upload_ldif(
    ldif: Annotated[str, Body()], connection: AuthenticatedConnection
) -> None:
    "Import LDIF"

    reader = LDIFReader(ldif.encode(), connection)
    try:
        reader.parse()
    except ValueError as e:
        raise HTTPException(HTTPStatus.UNPROCESSABLE_ENTITY, e.args[0])


@api.get("/search/{query:path}", tags=[Tag.NAVIGATION], operation_id="search")
async def search(query: str, connection: AuthenticatedConnection) -> list[SearchResult]:
    "Search the directory"

    if len(query) < settings.SEARCH_QUERY_MIN:
        return []

    if "=" in query:  # Search specific attributes
        if "(" not in query:
            query = f"({query})"
    else:  # Build default query
        query = "(|%s)" % "".join(p % query for p in settings.SEARCH_PATTERNS)

    # Collect results
    res = []
    async for entry in results(
        connection, connection.search(settings.BASE_DN, SCOPE_SUBTREE, query)
    ):
        res.append(
            SearchResult(
                dn=entry.dn,
                name=entry.attr("cn")[0] if "cn" in entry.attrs else entry.dn,
            )
        )
        if len(res) >= settings.SEARCH_MAX:
            break
    return res


@api.get("/whoami", tags=[Tag.MISC], operation_id="get_who_am_i")
async def whoami(connection: AuthenticatedConnection) -> str:
    "DN of the current user"
    return connection.whoami_s().replace("dn:", "")


@api.get("/subtree/{root_dn:path}", tags=[Tag.MISC], operation_id="get_subtree")
async def list_subtree(
    root_dn: str, connection: AuthenticatedConnection
) -> list[TreeItem]:
    "List the subtree below a DN"

    return sorted(
        [
            TreeItem.from_entry(entry)
            async for entry in results(
                connection,
                connection.search(
                    root_dn, SCOPE_SUBTREE, attrlist=WITH_OPERATIONAL_ATTRS
                ),
            )
            if root_dn != entry.dn
        ],
        key=lambda item: tuple(reversed(item.dn.lower().split(","))),
    )


@api.get("/range/{attribute}", tags=[Tag.MISC], operation_id="get_range")
async def attribute_range(attribute: str, connection: AuthenticatedConnection) -> Range:
    "List all values for a numeric attribute of an objectClass like uidNumber or gidNumber"

    schema = await get_schema(connection)
    obj = schema.get_obj(AttributeType, attribute)

    values = set(
        [
            int(entry.attrs[attribute][0])
            async for entry in results(
                connection,
                connection.search(
                    settings.BASE_DN,
                    SCOPE_SUBTREE,
                    f"({attribute}=*)",
                    attrlist=(attribute,),
                ),
            )
            if obj and obj.syntax == INTEGER
        ]
    )

    if not values:
        raise HTTPException(
            HTTPStatus.NOT_FOUND, f"No values found for attribute {attribute}"
        )

    minimum, maximum = min(values), max(values)
    return Range(
        min=minimum,
        max=maximum,
        next=min(set(range(minimum, maximum + 2)) - values),
    )


@api.get(
    "/schema",
    tags=[Tag.MISC],
    operation_id="get_schema",
    response_model_exclude_none=True,
    response_model_exclude_unset=True,
)
async def ldap_schema(connection: AuthenticatedConnection) -> Schema:
    "Dump the LDAP schema as JSON"
    assert settings.SCHEMA_DN, "An LDAP schema DN is required!"
    return frontend_schema(await get_schema(connection))


@api.get("/config", tags=[Tag.MISC], operation_id="get_config")
async def get_config() -> dict:
    "Get application configuration for the frontend"
    password_reset_enabled = bool(
        settings.SMTP_HOST
        and settings.SMTP_FROM
        and settings.PASSWORD_RESET_EMAIL_ATTR
    )

    return {
        "appTitle": settings.APP_TITLE,
        "passwordResetEnabled": password_reset_enabled,
        "passwordResetEmailAttr": settings.PASSWORD_RESET_EMAIL_ATTR,
    }


@api.post("/login", tags=[Tag.MISC], operation_id="post_login")
@rate_limit(
    settings.RATE_LIMIT_LOGIN_ATTEMPTS,
    settings.RATE_LIMIT_LOGIN_WINDOW_MINUTES,
)
async def login(
    request: Request,
    login_data: LoginRequest,
) -> Response:
    "Authenticate user and create session"
    
    # Skip session auth if BIND_DN is configured (demo mode)
    if settings.GET_BIND_DN():
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            "Session-based authentication is disabled when BIND_DN is configured",
        )
    
    connection = ldap_connect()
    
    if not settings.BASE_DN or not settings.SCHEMA_DN:
        await get_root_dse(connection)
    
    # Find user DN
    username = login_data.username
    try:
        # Optional DN pattern from settings (takes precedence)
        dn = settings.GET_BIND_PATTERN(username)

        if not dn:
            # Build a flexible search filter:
            # - exact match on LOGIN_ATTR (uid by default)
            # - exact match on cn
            # - prefix matches on cn / gn / sn
            escaped = escape_filter_chars(username)

            filter_parts = [
                f"({settings.LOGIN_ATTR}={escaped})",
                f"(cn={escaped})",
                f"(cn={escaped}*)",
                f"(gn={escaped}*)",
                f"(sn={escaped}*)",
            ]

            search_filter = "(|%s)" % "".join(filter_parts)

            # Use the same unique() helper as the rest of the codebase
            from .ldap_helpers import unique  # local import to avoid cycles

            entry = await unique(
                connection,
                connection.search(
                    settings.BASE_DN,
                    SCOPE_SUBTREE,
                    search_filter,
                ),
            )
            dn = entry.dn

        if not dn:
            connection.unbind_s()
            raise INVALID_CREDENTIALS([{"desc": "Invalid username or password"}])

        # Verify password
        try:
            await empty(connection, connection.simple_bind(dn, login_data.password))
        except INVALID_CREDENTIALS:
            connection.unbind_s()
            raise INVALID_CREDENTIALS([{"desc": "Invalid username or password"}])

        connection.unbind_s()
    except Exception as e:
        # Ensure connection is closed on any exception
        try:
            connection.unbind_s()
        except Exception:
            pass
        if isinstance(e, INVALID_CREDENTIALS):
            raise
        # Any error during search/bind is mapped to invalid credentials
        raise INVALID_CREDENTIALS([{"desc": "Invalid username or password"}])
    
    # Create session (store password for re-binding)
    session_id = create_session(dn, login_data.password)
    
    # Create response with cookie (200 OK to match OpenAPI schema and clients)
    response = Response(status_code=HTTPStatus.OK)
    response.set_cookie(
        key="session_id",
        value=session_id,
        httponly=True,
        # Only mark the cookie as secure when the request itself is HTTPS.
        # This allows session cookies to work on http://localhost in development.
        secure=request.url.scheme == "https",
        samesite="lax",
        max_age=settings.SESSION_EXPIRY_HOURS * 3600,
    )
    
    # Add rate limit headers using values calculated by the decorator
    # This ensures consistency even if concurrent requests arrive between decorator and endpoint
    remaining = getattr(request.state, "rate_limit_remaining", 0)
    reset_time = getattr(request.state, "rate_limit_reset_time", int(time.time() + settings.RATE_LIMIT_LOGIN_WINDOW_MINUTES * 60))
    max_requests = getattr(request.state, "rate_limit_max_requests", settings.RATE_LIMIT_LOGIN_ATTEMPTS)
    add_rate_limit_headers(
        response,
        max_requests,
        remaining,
        reset_time,
    )
    
    return response


@api.post("/logout", tags=[Tag.MISC], operation_id="post_logout")
async def logout(
    session_id: Annotated[str | None, Cookie()] = None,
) -> Response:
    "Logout and invalidate session"
    
    if session_id:
        delete_session(session_id)
    
    # Use 200 OK so that generated clients expecting a JSON/empty body with 200 work correctly
    response = Response(status_code=HTTPStatus.OK)
    response.delete_cookie(key="session_id")
    return response


@api.post(
    "/request-password-reset",
    tags=[Tag.MISC],
    operation_id="post_request_password_reset",
)
@rate_limit(
    settings.RATE_LIMIT_RESET_REQUESTS,
    settings.RATE_LIMIT_RESET_WINDOW_MINUTES,
)
async def request_password_reset(
    request: Request,
    reset_request: RequestPasswordResetRequest,
) -> Response:
    "Request a password reset token via email"
    
    # Ensure password reset by email is properly configured
    if (
        not settings.SMTP_HOST
        or not settings.SMTP_FROM
        or not settings.PASSWORD_RESET_EMAIL_ATTR
    ):
        raise HTTPException(
            HTTPStatus.SERVICE_UNAVAILABLE,
            "Password reset by email is not configured. Contact your administrator.",
        )
    
    connection = ldap_connect()
    
    if not settings.BASE_DN or not settings.SCHEMA_DN:
        await get_root_dse(connection)
    
    # Search for user by configured email attribute
    # Escape LDAP filter special characters to prevent injection
    email = reset_request.email.strip().lower()
    escaped_email = escape_filter_chars(email)
    
    # Primary attribute from settings; for backward compatibility, also
    # check common attributes if the configured one is different.
    search_attrs: list[str] = [settings.PASSWORD_RESET_EMAIL_ATTR]
    if settings.PASSWORD_RESET_EMAIL_ATTR not in {"mail", "email"}:
        search_attrs.extend(["mail", "email"])
    search_filters = [f"({attr}={escaped_email})" for attr in search_attrs]
    
    user_dn = None
    user_email = None
    
    for search_filter in search_filters:
        try:
            async for entry in results(
                connection,
                connection.search(
                    settings.BASE_DN,
                    SCOPE_SUBTREE,
                    search_filter,
                    attrlist=search_attrs,
                ),
            ):
                user_dn = entry.dn
                # Get email value from the first matching attribute
                for attr in search_attrs:
                    if attr in entry.attrs and entry.attr(attr):
                        user_email = entry.attr(attr)[0]
                        break
                break
        except Exception:
            continue
    
    connection.unbind_s()
    
    # Always return success to prevent email enumeration
    # But only send email if user was found
    if user_dn and user_email:
        from .auth import generate_reset_token, get_reset_token_expiry
        from .smtp_helpers import send_password_reset_email
        
        token = generate_reset_token()
        expiry = get_reset_token_expiry()
        
        # Store token in LDAP
        connection = ldap_connect()
        try:
            # Only auto-detect from root DSE when not already known
            if not settings.BASE_DN or not settings.SCHEMA_DN:
                await get_root_dse(connection)

            # We need to bind as admin to modify the user entry
            # For now, we'll use anonymous bind if possible, or require admin credentials
            # This is a limitation - in production, you'd want a service account
            try:
                # Try to bind anonymously first
                await empty(connection, connection.simple_bind("", ""))
            except Exception:
                # If anonymous bind fails, we need admin credentials
                admin_dn = settings.GET_BIND_DN()
                admin_pw = settings.GET_BIND_PASSWORD()
                if admin_dn and admin_pw:
                    await empty(connection, connection.simple_bind(admin_dn, admin_pw))
                else:
                    raise HTTPException(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        "Cannot modify LDAP entry. Admin credentials required.",
                    )

            # Get current entry
            entry = await get_entry_by_dn(connection, user_dn)

            # Add or replace reset token attributes
            modlist = []
            if settings.PASSWORD_RESET_TOKEN_ATTR in entry.attrs:
                modlist.append((1, settings.PASSWORD_RESET_TOKEN_ATTR, None))
            modlist.append((0, settings.PASSWORD_RESET_TOKEN_ATTR, [token.encode()]))

            if settings.PASSWORD_RESET_EXPIRY_ATTR in entry.attrs:
                modlist.append((1, settings.PASSWORD_RESET_EXPIRY_ATTR, None))
            modlist.append(
                (0, settings.PASSWORD_RESET_EXPIRY_ATTR, [str(int(expiry.timestamp())).encode()])
            )

            await empty(connection, connection.modify(user_dn, modlist))
        finally:
            try:
                connection.unbind_s()
            except Exception:
                pass
        
        # Send email
        base_url = str(request.base_url).rstrip("/")
        await send_password_reset_email(user_email, token, base_url)
    
    # Add rate limit headers using values calculated by the decorator
    # This ensures consistency even if concurrent requests arrive between decorator and endpoint
    remaining = getattr(request.state, "rate_limit_remaining", 0)
    reset_time = getattr(request.state, "rate_limit_reset_time", int(time.time() + settings.RATE_LIMIT_RESET_WINDOW_MINUTES * 60))
    max_requests = getattr(request.state, "rate_limit_max_requests", settings.RATE_LIMIT_RESET_REQUESTS)
    
    # Use 200 OK to align with the OpenAPI schema for this endpoint
    response = Response(status_code=HTTPStatus.OK)
    add_rate_limit_headers(
        response,
        max_requests,
        remaining,
        reset_time,
    )
    return response


@api.post(
    "/reset-password",
    tags=[Tag.MISC],
    operation_id="post_reset_password",
)
async def reset_password(
    reset_data: ResetPasswordRequest,
) -> Response:
    "Reset password using a token"
    
    connection = ldap_connect()
    
    if not settings.BASE_DN or not settings.SCHEMA_DN:
        await get_root_dse(connection)
    
    # Search for user with matching token
    # Escape LDAP filter special characters to prevent injection
    escaped_token = escape_filter_chars(reset_data.token)
    token_filter = f"({settings.PASSWORD_RESET_TOKEN_ATTR}={escaped_token})"
    
    user_dn = None
    expiry_timestamp = None
    
    try:
        async for entry in results(
            connection,
            connection.search(
                settings.BASE_DN,
                SCOPE_SUBTREE,
                token_filter,
                attrlist=[settings.PASSWORD_RESET_TOKEN_ATTR, settings.PASSWORD_RESET_EXPIRY_ATTR],
            ),
        ):
            user_dn = entry.dn
            if settings.PASSWORD_RESET_EXPIRY_ATTR in entry.attrs:
                expiry_str = entry.attr(settings.PASSWORD_RESET_EXPIRY_ATTR)[0]
                expiry_timestamp = int(expiry_str)
            break
    except Exception:
        pass
    
    connection.unbind_s()
    
    if not user_dn:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            "Invalid or expired reset token",
        )
    
    # Check expiration: token is invalid if expiry is missing or in the past
    if not expiry_timestamp or time.time() > expiry_timestamp:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            "Invalid or expired reset token",
        )
    
    # Reset password
    connection = ldap_connect()
    try:
        if not settings.BASE_DN or not settings.SCHEMA_DN:
            await get_root_dse(connection)
    
        # Bind as admin to modify password
        admin_dn = settings.GET_BIND_DN()
        admin_pw = settings.GET_BIND_PASSWORD()
        if admin_dn and admin_pw:
            await empty(connection, connection.simple_bind(admin_dn, admin_pw))
        else:
            # Try anonymous bind
            try:
                await empty(connection, connection.simple_bind("", ""))
            except Exception:
                raise HTTPException(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    "Cannot modify password. Admin credentials required.",
                )
    
        # Change password
        try:
            await empty(connection, connection.passwd(user_dn, None, reset_data.new_password))
        except Exception as e:
            raise HTTPException(
                HTTPStatus.BAD_REQUEST,
                f"Failed to reset password: {str(e)}",
            )
    
        # Remove reset token attributes
        entry = await get_entry_by_dn(connection, user_dn)
        modlist = []
        if settings.PASSWORD_RESET_TOKEN_ATTR in entry.attrs:
            modlist.append((1, settings.PASSWORD_RESET_TOKEN_ATTR, None))
        if settings.PASSWORD_RESET_EXPIRY_ATTR in entry.attrs:
            modlist.append((1, settings.PASSWORD_RESET_EXPIRY_ATTR, None))

        if modlist:
            await empty(connection, connection.modify(user_dn, modlist))
    finally:
        try:
            connection.unbind_s()
        except Exception:
            pass
    
    # Return 200 OK to match the OpenAPI schema and generated clients
    return Response(status_code=HTTPStatus.OK)
