# Fast and versatile LDAP editor

This is a *minimal* web interface for LDAP directories. Docker images for `linux/amd64` and `linux/arm64/v8` are [available](https://hub.docker.com/r/dnknth/ldap-ui).

![Screenshot](https://github.com/dnknth/ldap-ui/blob/main/screenshot.png?raw=true)

Features:

* Directory tree view
* Entry creation / modification / deletion
* LDIF import / export
* Image support for the `jpegPhoto` and `thumbnailPhoto` attributes
* Schema aware
* Simple search (configurable)
* Asynchronous LDAP backend with decent scalability
* Available as [Docker image](https://hub.docker.com/r/dnknth/ldap-ui/)

The app always requires authentication, even if the directory permits anonymous access. User credentials are validated through a simple `bind` on the directory (SASL is not supported). What a particular user can see (and edit) is governed entirely by directory access rules. The app shows the directory contents, nothing less and nothing more.

## Usage

### Environment variables

LDAP access is controlled by the following optional environment variables, possibly from a `.env` file:

**Application Configuration:**

* `APP_TITLE`: Title displayed on the login page, defaults to `LDAP-UI`.

**LDAP Configuration:**

* `LDAP_URL`: Connection URL, defaults to `ldap:///`.
* `BASE_DN`: Search base, e.g. `dc=example,dc=org`.
* `SCHEMA_DN`: # DN to obtain the directory schema, e.g. `cn=subSchema`.
* `LOGIN_ATTR`: User name attribute, defaults to `uid`.

* `USE_TLS`: Enable TLS, defaults to true for `ldaps` connections. Set it to a non-empty string to force `STARTTLS` on `ldap` connections.
* `INSECURE_TLS`: Do not require a valid server TLS certificate, defaults to false, implies `USE_TLS`.

**Session Configuration:**

* `SESSION_EXPIRY_HOURS`: Duration of session validity in hours, defaults to 24.

**SMTP Configuration (for password reset):**

* `SMTP_HOST`: SMTP server hostname (required if password reset is enabled).
* `SMTP_PORT`: SMTP server port, defaults to 587.
* `SMTP_USER`: SMTP username (optional, if authentication is required).
* `SMTP_PASSWORD`: SMTP password (optional, if authentication is required).
* `SMTP_USE_TLS`: Use TLS for SMTP connection, defaults to true.
* `SMTP_FROM`: Sender email address (required if password reset is enabled).
* `SMTP_FROM_NAME`: Sender name in emails (optional).

**Password Reset Configuration:**

* `RESET_TOKEN_EXPIRY_HOURS`: Duration of password reset token validity in hours, defaults to 2.
* `PASSWORD_RESET_TOKEN_ATTR`: LDAP attribute name for storing reset token, defaults to `passwordResetToken`.
* `PASSWORD_RESET_EXPIRY_ATTR`: LDAP attribute name for storing token expiration, defaults to `passwordResetExpiry`.
* `PASSWORD_RESET_EMAIL_ATTR`: LDAP attribute used to look up users for password reset emails (for example `mail` or `email`). If not set, email-based password reset is disabled and the UI hides the “Forgot password?” link; password changes must then be performed by an administrator.

**Rate Limiting Configuration:**

* `RATE_LIMIT_LOGIN_ATTEMPTS`: Maximum number of login attempts per IP, defaults to 5.
* `RATE_LIMIT_LOGIN_WINDOW_MINUTES`: Time window for login attempts in minutes, defaults to 15.
* `RATE_LIMIT_RESET_REQUESTS`: Maximum number of password reset requests per IP, defaults to 3.
* `RATE_LIMIT_RESET_WINDOW_MINUTES`: Time window for password reset requests in minutes, defaults to 60.

if `BASE_DN` or `SCHEMA_DN` are not provided explicitly, auto-detection from the root DSE is attempted.
For this to work, the root DSE must be readable anonymously, e.g. with the following ACL line for OpenLDAP:

```text
access to dn.base="" by * read
```

For finer-grained control, see [settings.py](settings.py).

### Docker

For the impatient: Run it with

```shell
docker run -p 127.0.0.1:5000:5000 \
    -e LDAP_URL=ldap://your.openldap.server/ \
    dnknth/ldap-ui:latest
```

For the even more impatient: Start a demo with

```shell
docker compose up -d
```

and go to <http://localhost:5000/>. You are automatically logged in as `Fred Flintstone`.

### Pip

Install the `python-ldap` dependency with your system's package manager.
Otherwise, Pip will try to compile it from source and this will likely fail because it lacks a development environment.

Then install `ldap-ui` in a virtual environment:

```shell
python3 -m venv --system-site-packages venv
. venv/bin/activate
pip3 install ldap-ui
```

Possibly after a shell `rehash`, it is available as `ldap-ui`:

```text
Usage: ldap-ui [OPTIONS]

Options:
  -b, --base-dn TEXT              LDAP base DN. Required unless the BASE_DN
                                  environment variable is set.
  -h, --host TEXT                 Bind socket to this host.  [default:
                                  127.0.0.1]
  -p, --port INTEGER              Bind socket to this port. If 0, an available
                                  port will be picked.  [default: 5000]
  -l, --log-level [critical|error|warning|info|debug|trace]
                                  Log level. [default: info]
  --version                       Display the current version and exit.
  --help                          Show this message and exit.
```

## Docker Compose

Two Docker Compose configurations are provided:

**Production mode** (`docker-compose.yml`):

* Session-based authentication is required
* Users must log in through the login page
* No `BIND_DN` configured (mode démo disabled)
* Start with: `docker-compose up -d`

**Demo mode** (`docker-compose.demo.yml`):

* Automatic authentication with configured credentials
* No login page required
* `BIND_DN` and `BIND_PASSWORD` are configured
* **WARNING**: For demo purposes only, not for production use
* Start with: `docker-compose -f docker-compose.demo.yml up -d`

## Development

Prerequisites:

* [GNU make](https://www.gnu.org/software/make/)
* [node.js](https://nodejs.dev) LTS version with NPM
* [Python3](https://www.python.org) ≥ 3.7
* [pip3](https://packaging.python.org/tutorials/installing-packages/)
* [python-ldap](https://pypi.org/project/python-ldap/); To compile the Python module:
  * Debian / Ubuntu: `apt-get install libsasl2-dev python-dev libldap2-dev libssl-dev`
  * RedHat / CentOS: `yum install python-devel openldap-devel`

`ldap-ui` consists of a Vue frontend and a Python backend that roughly translates a subset of the LDAP protocol to a stateless ReST API.

For the frontend, `npm run build` assembles everything in `backend/ldap_ui/statics`.

Review the configuration in [settings.py](settings.py). It is short and mostly self-explaining.
Most settings can (and should) be overridden by environment variables or settings in a `.env` file; see [env.demo](env.demo) or [env.example](env.example).

The backend can be run locally with `make`, which will also install dependencies and build the frontend if needed.

To generate TypeScript types from the OpenAPI schema:

1. Start the backend server (e.g., `make debug` or `uv run ldap-ui`)
2. Run `npm run generate-openapi` to fetch the OpenAPI schema from the running server
3. Run `npm run generate` to generate TypeScript types from the schema

## Notes

### Authentication methods

The UI supports session-based authentication with a login page.

**Session-based authentication (default):**

The application uses a login page where users enter their username and password. Upon successful authentication, a session cookie is created and stored. The session is valid for the duration specified by `SESSION_EXPIRY_HOURS` (default: 24 hours).

How the `bind` DN is obtained from a given username depends on a combination of OS environment variables, possibly from a `.env` file:

1. Search by some attribute. By default, this is the `uid`, which can be overridden by the environment variable `LOGIN_ATTR`, e.g. `LOGIN_ATTR=cn`.
2. If the environment variable `BIND_PATTERN` is set, then no search is performed. Login with a full DN can be configured with `BIND_PATTERN=%s`, which for example allows to login as user `cn=admin,dc=example,dc=org`. If a partial DN like `BIND_PATTERN=%s,dc=example,dc=org` is configured, the corresponding login would be `cn=admin`. If a specific pattern like `BIND_PATTERN=cn=%s,dc=example,dc=org` is configured, the login name is just `admin`.

**Password reset:**

Users can request a password reset by providing their email address. The system searches for the user by the `mail` attribute (or `email` as fallback) in the LDAP directory. A reset token is generated and stored in the user's LDAP entry in the attribute specified by `PASSWORD_RESET_TOKEN_ATTR`. An email with a reset link is sent to the user's email address. The token expires after the duration specified by `RESET_TOKEN_EXPIRY_HOURS` (default: 2 hours). The reset tokens are stored in LDAP on the user entry and are automatically removed after successful password reset or expiration.

**Demo mode:**

If security is no concern, then a fixed `BIND_DN` and `BIND_PASSWORD` can be set in the environment. This disables session-based authentication and automatically logs in as the specified user. This is for demo purposes only, and probably a very bad idea if access to the UI is not restricted by any other means.

### Searching

Search uses a (configurable) set of criteria (`cn`, `gn`, `sn`, and `uid`) if the query does not contain `=`.
Wildcards are supported, e.g. `f*` will match all `cn`, `gn`, `sn`, and `uid` starting with `f`.
Additionally, arbitrary attributes can be searched with an LDAP filter specification, for example `sn=F*`.

### Caveats

* The software works with [OpenLdap](http://www.openldap.org) using simple bind. Other directories have not been tested much, although [389 DS](https://www.port389.org) works to some extent.
* SASL authentication schemes are presently not supported.
* Passwords are transmitted as plain text. The LDAP server is expected to hash them (OpenLdap 2.4 does). I strongly recommend to expose the app through a TLS-enabled web server.
* Session-based authentication is used by default (unless `BIND_DN` is configured for demo mode).
* Rate limiting is implemented for login and password reset endpoints to prevent brute force attacks and email spam.

## Q&A

* Q: Why are some fields not editable?
  * A: The RDN of an entry is read-only. To change it, rename the entry with a different RDN, then change the old RDN and rename back. To change passwords, click on the question mark icon on the right side. Binary fields (as per schema) are read-only. You do not want to modify them accidentally.
* Q: Why did you write this?
  * A: [PHPLdapAdmin](http://phpldapadmin.sf.net/) has not seen updates for ages. I needed a replacement, and wanted to try Vue.

## Acknowledgements

The Python backend uses [FastAPI](https://fastapi.tiangolo.com). The UI is built with [Vue.js](https://vuejs.org) and [Tailwind CSS](https://tailwindcss.com/). Kudos to the authors of these elegant frameworks!
