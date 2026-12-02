# imap-watcher

A lightweight, hardened Linux `systemd` service written in Python (3.11+) that monitors a shared IMAP mailbox in real time (RFC 2177 `IDLE` with polling fallback) and automatically replies to matching messages based on subject, body, and sender rules — **using certificate-only authentication (no username or password)**.

## Key Features

- **Certificate-only authentication** (config loader explicitly rejects `username`, `password`, and `client_secret` keys):
  - **`mtls_external`**: Mutual TLS (X.509 client certificate + private key) with SASL `EXTERNAL` for Dovecot, Cyrus, Postfix, Exim, or internal PKI mail servers. Zero third-party Python dependencies.
  - **`xoauth2_cert`**: X.509 certificate-signed OAuth2 client-credentials flow (MSAL) with SASL `XOAUTH2` for Microsoft 365 / Exchange Online shared mailboxes (`IMAP.AccessAsApp` + `SMTP.SendAsApp`).
- **Shared-mailbox safe**:
  - Fetches messages with `BODY.PEEK[]` so messages stay unread for human agents (`mark_as_seen = false` by default).
  - Supports tagging replied emails with custom IMAP keywords (e.g. `$AutoReplied`).
  - Initializes a UID watermark on first startup (`process_existing_on_first_run = false`) so existing mail does not trigger a reply storm.
  - Deduplicates by `(UIDVALIDITY, UID)` and `Message-ID` in SQLite.
- **RFC 3834 auto-responder safeguards**:
  - Never replies to its own shared mailbox, bounces (`Return-Path: <>`), `noreply@` / `mailer-daemon@` addresses, mailing lists (`List-Id`, `List-Unsubscribe`), or automated messages (`Auto-Submitted`, `Precedence: bulk/list/junk`, `X-Auto-Response-Suppress`).
  - Sets `Auto-Submitted: auto-replied`, `Precedence: bulk`, `X-Auto-Response-Suppress: All`, `In-Reply-To`, and `References` on every reply.
  - Per-sender+rule cooldown and global hourly reply circuit breaker.
- **Linux `systemd` native**:
  - `Type=notify` + `WatchdogSec=120` via pure-Python `sd_notify`.
  - Hardened unit file (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, optional `LoadCredential=`).
  - Instant graceful shutdown on `SIGTERM`/`SIGINT` even while blocked in IMAP `IDLE`.

## Quick Installation on Linux

```bash
chmod +x deploy/install.sh
sudo ./deploy/install.sh            # For mTLS + SASL EXTERNAL (no external packages)
# OR for Microsoft 365 / Exchange Online certificate XOAUTH2:
sudo ./deploy/install.sh --m365
```

## Authentication Setup

### Option A: Mutual TLS + SASL EXTERNAL (`mode = "mtls_external"`)

1. Issue a client certificate signed by your mail server's trusted CA (CN or SAN mapped to the service/mailbox identity).
2. Configure your IMAP server (e.g. Dovecot):
   ```ini
   ssl_verify_client_cert = yes
   auth_ssl_require_client_cert = yes
   auth_ssl_username_from_cert = yes
   auth_mechanisms = external
   ```
   For shared namespaces in Dovecot/Cyrus, set `imap.folder = "Shared/support"` (or set `auth.authzid = "support@example.com"` if your server authorizes directly into the shared mailbox via SASL `EXTERNAL` authzid).
3. Configure your SMTP server (e.g. Postfix):
   - Either enable `AUTH EXTERNAL` over TLS (`smtp.authenticate = true`), or
   - Authenticate strictly via mTLS client certificate (`permit_tls_clientcerts` with `relay_clientcerts`) and set `smtp.authenticate = false`.
4. Place `client.crt` and `client.key` in `/etc/imap-watcher/certs/` (with `chmod 0600` on `client.key`).

### Option B: Microsoft 365 Shared Mailbox with Certificate (`mode = "xoauth2_cert"`)

1. Register an Entra ID (Azure AD) application and upload your X.509 public certificate (`client.crt`) — no client secret.
2. Grant application permissions `IMAP.AccessAsApp` and `SMTP.SendAsApp` (Office 365 Exchange Online) with admin consent.
3. Grant the app's service principal access to the shared mailbox via Exchange Online PowerShell (`New-ServicePrincipal` + `Add-MailboxPermission`).
4. In `/etc/imap-watcher/config.toml`:
   ```toml
   [auth]
   mode = "xoauth2_cert"
   tenant_id = "<your-tenant-id>"
   client_id = "<your-app-client-id>"
   cert_file = "/etc/imap-watcher/certs/client.crt"
   key_file = "/etc/imap-watcher/certs/client.key"

   [imap]
   host = "outlook.office365.com"
   port = 993
   shared_mailbox = "support@contoso.com"

   [smtp]
   host = "smtp.office365.com"
   port = 587
   use_starttls = true
   ```

## Testing & Running

```bash
# 1. Validate TOML, regex rules, and certificate files
sudo -u imap-watcher /opt/imap-watcher/.venv/bin/imap-watcher \
  --config /etc/imap-watcher/config.toml --check-config

# 2. Dry-run once against pending messages (never sends SMTP)
sudo -u imap-watcher /opt/imap-watcher/.venv/bin/imap-watcher \
  --config /etc/imap-watcher/config.toml --dry-run --once

# 3. Start and enable the systemd service
sudo systemctl enable --now imap-watcher.service
sudo systemctl status imap-watcher.service
sudo journalctl -u imap-watcher.service -f
```

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
