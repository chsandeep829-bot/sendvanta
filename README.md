# Sendvanta — by Sandeep Developments

Sendvanta is a multi-user email workspace built on Cloudflare Workers, Workers Static Assets, and an isolated Turso/libSQL database. Every person signs in to their own workspace. Gmail mailboxes, API keys, user-created templates, contacts, and activity logs are scoped to that signed-in user.

## Product and production URLs

- Product: **Sendvanta**
- Publisher: **Sandeep Developments**
- Production URL: https://sendvanta.s-d.us.ci
- Login: https://sendvanta.s-d.us.ci/login
- Google OAuth callback: https://sendvanta.s-d.us.ci/auth/google/callback
- Legal pages: /terms and /privacy

## Authentication and access control

- Google OAuth sign-in and email/password registration/sign-in for the Sendvanta workspace. Project Authentication also supports Google, GitHub, and email/password sign-in through the browser SDK.
- New email/password accounts must verify ownership of their email address.
- Passwords use PBKDF2-SHA-256 with per-user random salts.
- Password reset links are single-use and expire after one hour.
- Remember Me sessions last 14 days; non-remembered sessions last 8 hours.
- Dashboard pages and session APIs require sign-in. API-key email sending is separately authenticated using a user-owned, revocable Bearer key.
- Rate limiting applies to registration, login and reset flows.
- Google Gmail authorization is always granted by the mailbox owner. A user's API key cannot send through another user's Gmail mailbox.

## Sending

- Gmail API sends from the Gmail mailbox selected by the signed-in user. There is no custom From field in the dashboard or public Email API.
- Users may connect multiple Gmail accounts and explicitly select the mailbox used for each send.
- Each mailbox has a 500-successful-send rolling 24-hour application safety cap. Google's own quotas and policies may be lower or different. Sendvanta does not automatically rotate accounts to evade provider limits.
- Email activity and sending limits are scoped to the user and Gmail mailbox.

## Templates

Sendvanta provides shared system templates and private user-created templates.

### Built-in shared templates

- `confirm_registration` — verify a new account's email address.
- `password_reset` — reset a forgotten password.
- `welcome` — welcome a newly verified user.
- `password_changed` — notify a user after a password change.
- `new_login` — notify a user about a new sign-in.
- `api_key_created` — notify a user that an API key was created.
- `usage_milestone` — notify about a mailbox sending milestone.

System templates are stored centrally and are available to all signed-in users. Registration and other system notifications use the shared templates and the administrator-configured transactional provider. Sendvanta prefers Resend using `RESEND_API_KEY` and `RESEND_FROM_EMAIL`, so account verification and password-reset delivery do not depend on a user account or connected Gmail mailbox. The legacy `SENDVANTA_API_KEY` Gmail-backed route remains as a fallback only.

Template variables use `{{variable_name}}` placeholders. HTML templates are sent as multipart/alternative messages with a plain-text fallback. Values inserted into HTML are HTML-escaped.

### Compose template variables

When a system or personal template is selected in Compose Email, Sendvanta automatically builds the TEMPLATE VARIABLES JSON object. Shared templates use their declared `variables_json` keys plus any placeholders found in the template content; personal templates use placeholders such as `{{name}}`. Known values such as the recipient email and dashboard URL are prefilled. Unknown or one-time values (for example verification and password-reset URLs) remain blank and must be supplied before sending.

### User templates

Each signed-in user can create, edit, list and delete their own plain-text templates. A user cannot read or send another user's private templates.

## Full API documentation

See [API.md](API.md) for complete setup, authentication, endpoint details, request examples, template variables, responses, errors, and usage limits. The signed-in dashboard's **Email → Email API** page also includes the documentation with a **Copy full documentation** button.

## Authentication API

See [AUTHENTICATION.md](AUTHENTICATION.md) for project setup, SDK integration, Email/Password, Google and GitHub sign-in, sessions, errors, and security notes.

## Email API

Email API key management is located under **Email → Email API** in the dashboard. Authentication project keys are separate and must not be used as Email API keys.

Create an API key in the signed-in workspace. The raw key is displayed only once; Sendvanta stores only its SHA-256 hash. Keys are scoped to their owner.

Endpoint: `POST https://sendvanta.s-d.us.ci/v1/emails`

Headers:
```http
Authorization: Bearer sv_live_YOUR_KEY
Content-Type: application/json
```

Send a plain-text email:
```json
{
  "to": "recipient@example.com",
  "subject": "Hello",
  "text": "Message body",
  "account_id": "optional-connected-mailbox-id"
}
```

Send a shared system template:
```json
{
  "to": "recipient@example.com",
  "template_key": "welcome",
  "variables": {
    "user_email": "recipient@example.com",
    "dashboard_url": "https://sendvanta.s-d.us.ci"
  }
}
```

Send a private template owned by the API key's user:
```json
{
  "to": "recipient@example.com",
  "template_id": "YOUR_PRIVATE_TEMPLATE_ID",
  "variables": {
    "name": "Alex"
  }
}
```

Optional `account_id` selects one of the API key owner's already-connected Gmail mailboxes. If omitted, the user's selected/default mailbox is used. The API does not accept a custom `from` field.

### Dashboard template endpoints

- `GET /api/system-templates` — list shared built-in templates (requires a session).
- `POST /api/send-template` — send a shared template (`template_key`) or the current user's private template (`template_id`).
- `GET/POST /api/templates` — list or create/update the current user's private templates.
- `DELETE /api/templates/:id` — delete a private template owned by the current user.

## Other workspace features

- Gmail account connect, select and disconnect.
- Sending history, in-app notifications and account-level usage.
- User-owned API key management.
- User-owned contact management with consent status. Contacts with unknown or unsubscribed consent must not be used for marketing.
- Terms of Service and Privacy Policy pages.

## Administrator configuration

Configure the following as GitHub Actions secrets/variables. Never put secrets in source code or send them in chat.

Secrets:
- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `SESSION_SECRET`
- `TOKEN_ENCRYPTION_KEY` (64 hexadecimal characters / 32 random bytes)
- `TURNSTILE_SECRET`
- `TURNSTILE_SITE_KEY` (Cloudflare Turnstile site key)
- `RESEND_API_KEY` (Resend transactional email API key; recommended for registration verification and password resets)
- `RESEND_FROM_EMAIL` (sender identity verified in Resend, e.g. `Sendvanta <no-reply@example.com>`)
- `SENDVANTA_API_KEY` (optional legacy fallback for system email; its owner must have a connected Gmail mailbox)

The Resend API key and sender are application-wide configuration. Individual users do not enter provider credentials.

Google OAuth must authorize both the existing workspace callback above and the project Authentication callback `https://sendvanta.s-d.us.ci/v1/auth/oauth/google/callback`. Project GitHub OAuth uses `https://sendvanta.s-d.us.ci/v1/auth/oauth/github/callback`. Add the project Google callback to the same Google OAuth client before enabling Google for a project. Gmail's `gmail.send` scope may require Google's OAuth verification before unrestricted public use.

## Cloudflare and database

- Worker entry point: `worker.js`
- Static assets: `public/`
- Turso database: `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`
- Migration `0007_turso_sendvanta_isolated.sql` creates only `sv_`-prefixed Sendvanta tables; existing platform tables/data are not modified.
- Existing domain records from the former Domains feature are retained; they are not required for Gmail sending.

## Development and deployment

- `npm start` / `npm run dev` — run the Cloudflare Worker locally with Wrangler (copy `.env.example` to `.dev.vars`).
- `node --check worker.js` — check Worker syntax.
- `npm test` — run source smoke tests, including browser script parsing and API/migration assertions.
- Pushes to `main` run the GitHub Actions deployment workflow. The workflow validates required auth/email configuration, syncs runtime secrets, applies the isolated migration, deploys Worker/static assets and verifies health including Turnstile and transactional email readiness.

The 500-send cap is an application safety limit, not a promise of Google's quota. Gmail API sending must comply with Google policies and applicable anti-spam and privacy requirements. Obtain appropriate recipient consent and honor unsubscribe requests.


## Sandeep Database and Sandeep Storage

Users create independently named databases from the Sendvanta **Database & Storage** dashboard. Each database runs as its own Sandeep Database instance and receives a public API URL:

`https://sendvanta.s-d.us.ci/v1/database/{database-name}`

Use **Generate API Key** on the database card to create a database-scoped `sdb_live_...` bearer key. The raw key is shown once and is not stored in plaintext. A key is accepted only for the database to which it was issued. Existing Sendvanta workspace API keys are not database keys.

Database REST endpoints (replace `{database-name}` with the created name):

- `GET /health`
- `GET /kv`
- `GET /kv/:key`
- `PUT /kv/:key` with `{"value":"..." }`
- `DELETE /kv/:key`
- `GET /tables`
- `POST /tables/:name` with `{"columns":["name","email"]}`
- `GET /tables/:name`
- `POST /tables/:name/rows` with `{"row":{"name":"...","email":"..."}}`
- `PUT /tables/:name/rows/:id`
- `DELETE /tables/:name/rows/:id`

Example:

```bash
curl -X PUT "https://sendvanta.s-d.us.ci/v1/database/my_app_db/kv/theme" \
  -H "Authorization: Bearer sdb_live_YOUR_DATABASE_KEY" \
  -H "Content-Type: application/json" \
  -d '{"value":"dark"}'
```

Sandeep Storage stores file payloads in the configured private Telegram channel and metadata in Sandeep Database. Telegram Bot API downloads are limited to 20 MB per object. Configure `TELEGRAM_BOT_TOKEN` and `TELEGRAM_STORAGE_CHAT_ID` as GitHub Actions secrets; the bot must be an administrator of the private channel with permission to post.

**Database runtime:** Sendvanta now runs Sandeep Database directly in SQLite-backed Cloudflare Durable Objects. The production Worker no longer builds or starts Docker images or Cloudflare Containers. Each named database is routed to its own Durable Object instance and its SQLite storage is persisted by Cloudflare. Cloudflare Durable Objects are a metered service; removing Docker does not mean all hosting or storage usage is free.

Auth and Email continue to use the existing Turso adapter. Do not remove Turso until their data-preserving migration to Sandeep Database is implemented and verified.
