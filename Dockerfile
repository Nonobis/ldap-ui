FROM alpine:3

# Install runtime dependencies (needed at runtime)
RUN apk add --no-cache \
    openldap

# Install build dependencies
RUN apk add --no-cache \
    py3-pip \
    py3-pyldap \
    nodejs \
    npm \
    python3-dev \
    openldap-dev \
    gcc \
    musl-dev \
    libffi-dev \
    openssl-dev

# Copy project files
WORKDIR /app
COPY . .

# Build frontend
RUN npm install && npm run build

# Install Python package
RUN pip3 install --break-system-packages -e .

# Remove build dependencies (keep openldap for runtime)
RUN apk del \
    py3-pip \
    nodejs \
    npm \
    python3-dev \
    openldap-dev \
    gcc \
    musl-dev \
    libffi-dev \
    openssl-dev

EXPOSE 5000
CMD ["ldap-ui", "--host", "0.0.0.0"]
