# Sendvanta Email API

Email API keys are managed under **Email → Email API** in the Sendvanta dashboard. Authentication project keys are separate; see [Authentication setup](AUTHENTICATION.md).

**Production base URL:** https://sendvanta.s-d.us.ci  
**Public send endpoint:** POST `/v1/emails` — full URL: `https://sendvanta.s-d.us.ci/v1/emails`

## 1. How the API works

Your backend sends a JSON request to Sendvanta. Sendvanta validates the API key, identifies the Sendvanta user who owns it, chooses a Gmail mailbox already connected by that user, renders an optional template, and sends through the Gmail API.

API keys, connected Gmail mailboxes, and private templates are user-scoped. One user's key cannot access another user's mailboxes or private templates.

## 2. Configure your Sendvanta account

1. Sign in at https://sendvanta.s-d.us.ci.
2. Open **Gmail accounts** and connect a Gmail mailbox. The mailbox owner must complete Google's authorization.
3. Open **Email → Email API**, enter a descriptive name, and select **Create key**.
4. Copy the generated `sv_live_...` key immediately. The full secret is displayed only once; Sendvanta stores its SHA-256 hash.
5. Save it in your backend's secret manager or server environment variable, for example `SENDVANTA_API_KEY`.
6. Never put the key in browser JavaScript, a mobile app bundle, a public repository, a URL, or a client-side environment variable.
7. Optionally create private templates in the dashboard's **Templates** page.

Each Sendvanta user creates their own key and connects their own Gmail mailbox. Do not share one user's key with other users.

## 3. Authentication

Include these HTTP headers:

```http
Authorization: Bearer sv_live_YOUR_API_KEY
Content-Type: application/json
```

Use HTTPS. Do not send the key in a query parameter. If a key is lost or exposed, revoke it in the dashboard and create a replacement.

## 4. Send a regular email

Required JSON properties: `to`, `subject`, and `text` (or `body`).

```bash
curl -X POST "https://sendvanta.s-d.us.ci/v1/emails" \
  -H "Authorization: Bearer $SENDVANTA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "customer@example.com",
    "subject": "Your order is confirmed",
    "text": "Thank you for your order."
  }'
```

Validation: recipient must be a valid email address; subject is limited to 200 characters; message is limited to 20,000 characters.

## 5. Send using a built-in system template

Send `template_key` and a `variables` object instead of `subject` and `text`:

```json
{
  "to": "customer@example.com",
  "template_key": "welcome",
  "variables": {
    "user_email": "customer@example.com",
    "dashboard_url": "https://sendvanta.s-d.us.ci"
  }
}
```

Available built-in templates and required variables:

| Template key | Required variables |
|---|---|
| `confirm_registration` | `verify_url`, `user_email` |
| `password_reset` | `reset_url`, `user_email` |
| `welcome` | `user_email`, `dashboard_url` |
| `password_changed` | `support_email`, `dashboard_url` |
| `new_login` | `signed_in_at`, `support_email` |
| `api_key_created` | `key_name`, `dashboard_url` |
| `usage_milestone` | `count`, `mailbox_email`, `dashboard_url` |

All required placeholders must be present. Authentication and account transactional emails are normally sent automatically by Sendvanta. Do not invent or reuse another user's one-time verification or password-reset token.

## 6. Configure password reset emails for your application

Use this flow when your own website/app wants Sendvanta to deliver password-reset emails. Your application—not Sendvanta—must create, validate, expire, and consume the reset token.

### Step A — Add the Sendvanta API key to GitHub

1. In Sendvanta, open **API keys** and create a key.
2. In your application repository, open **Settings → Secrets and variables → Actions → New repository secret**.
3. Set the name to `SENDVANTA_API_KEY` and paste the `sv_live_...` key as its value.
4. In your GitHub Actions workflow, expose it to the backend deployment/runtime configuration. Do not print it, commit it, or expose it to browser/client code.

Example workflow environment:

```yaml
env:
  SENDVANTA_API_KEY: ${{ secrets.SENDVANTA_API_KEY }}
```

A GitHub Actions secret is available only to workflow jobs that are explicitly given it. If your app runs on a separate server/Worker, also configure the same value as a secret in that hosting provider's runtime environment; a GitHub secret by itself is not automatically available to an already-running application.

### Step B — Generate a secure, one-time reset link in your backend

1. Generate a cryptographically random token (at least 32 random bytes).
2. Store only a hash of that token with the user ID and a short expiry (15–30 minutes is a common choice). Invalidate any older unused reset token for that user.
3. Build a link to your own app's reset page, for example `https://YOUR_APP_DOMAIN/reset-password?token=ONE_TIME_TOKEN`. Use a fixed, trusted app base URL from server configuration—not an untrusted Host header or user-supplied URL.
4. Send the link with the `password_reset` template below.
5. When the user submits a new password, hash the presented token and compare it to the stored hash; reject expired or already-used tokens. Mark the token used after a successful password change. Never log or reuse reset tokens.

### Step C — Call the Sendvanta password-reset template from your backend

```javascript
const response = await fetch("https://sendvanta.s-d.us.ci/v1/emails", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${process.env.SENDVANTA_API_KEY}`,
    "Content-Type": "application/json"
  },
  body: JSON.stringify({
    to: user.email,
    template_key: "password_reset",
    variables: {
      user_email: user.email,
      reset_url: resetUrl
    }
  })
});

if (!response.ok) {
  const error = await response.json().catch(() => ({}));
  throw new Error(`Password reset email failed (${response.status}): ${error.error || "Unknown error"}`);
}
```

Required template variables: `user_email` and `reset_url`. The `reset_url` must point to your own app's reset-password page and include the one-time token generated by your backend. Sendvanta only delivers the email; it does not create or validate your app's reset token, change your app's password, or host your reset page.

### Sendvanta website's own Forgot Password and Account Verification

Sendvanta's own account-verification and password-reset emails use the **Resend transactional email provider** when configured. This is separate from the public `/v1/emails` API, which sends through the Gmail mailbox owned by the API-key user.

Configure these GitHub Actions repository secrets:

- `RESEND_API_KEY`: a Resend API key with permission to send email.
- `RESEND_FROM_EMAIL`: a sender identity/domain verified in Resend, for example `Sendvanta <no-reply@your-domain.com>`.

The deployment workflow syncs both values to the Cloudflare Worker. The health endpoint reports whether transactional email is configured. If Resend is not configured, the optional legacy `SENDVANTA_API_KEY` fallback can be used, but its owner must have a connected Gmail mailbox; Resend is recommended to avoid that account dependency.

Sendvanta creates and validates its own one-time verification/reset tokens. It sends the `confirm_registration` template with `verify_url` and `user_email`, and the `password_reset` template with `reset_url` and `user_email`. Token validation, expiry, email verification, and password changes remain controlled by the website.

---

## 7. Send using a private template

Create a private template under **Templates** in the dashboard. Add placeholders such as `{{name}}` to the subject or body. Send with the template ID:

```json
{
  "to": "customer@example.com",
  "template_id": "YOUR_PRIVATE_TEMPLATE_ID",
  "variables": {
    "name": "Alex"
  }
}
```

The template must belong to the same Sendvanta user who owns the API key. Missing variables return HTTP 400. Values inserted into HTML templates are HTML-escaped.

## 8. Select a connected Gmail mailbox

The optional `account_id` selects a mailbox connected to the API key owner. If omitted, Sendvanta uses that user's selected/default connected Gmail mailbox.

```json
{
  "to": "customer@example.com",
  "subject": "Hello",
  "text": "Message from Sendvanta.",
  "account_id": "YOUR_CONNECTED_GMAIL_ACCOUNT_ID"
}
```

The sender is always the selected Gmail mailbox. Custom `from` and `from_email` properties are not supported and are rejected.

## 9. Success response

A successful request returns HTTP 200:

```json
{
  "data": {
    "id": "SENDVANTA_MESSAGE_ID",
    "provider_message_id": "GMAIL_MESSAGE_ID",
    "account_id": "CONNECTED_ACCOUNT_ID",
    "sent_24h": 1,
    "limit": 500
  }
}
```

Save the returned IDs for your own application logs. A successful response means Gmail accepted the message for sending.

## 10. HTTP errors

| Status | Meaning |
|---|---|
| 400 | Invalid JSON, invalid recipient, missing subject/body, unsupported custom sender, or missing template variables |
| 401 | Missing, malformed, invalid, or revoked Bearer API key |
| 404 | Template does not exist or is not owned by this API key's user |
| 409 | No connected/eligible Gmail mailbox for this user |
| 429 | Mailbox reached the 500 successful-send rolling 24-hour application safety cap |
| 502 | Gmail/provider send failed; inspect the JSON `error` and optional `code` |

Error responses contain JSON with an `error` message. Some send failures also include a machine-readable `code`.

## 11. Limits and responsible use

- Sendvanta's application safety cap is 500 successful sends per connected Gmail mailbox per rolling 24 hours. Google's own quotas may be lower.
- Follow Google API quotas and policies. Do not rotate accounts to bypass provider limits.
- Send only to recipients who expect your message. Respect consent, unsubscribe requests, and applicable anti-spam/privacy laws.
- API keys are user-scoped and revocable. Revoke compromised keys and create replacements.
- The public API-key endpoint does not expose other users, Gmail mailboxes, or private templates.

## 12. API endpoint summary

| Method | Endpoint | Authentication | Purpose |
|---|---|---|---|
| POST | `/v1/emails` | Bearer API key | Send plain text or template-based email |
| GET | `/api/keys` | Dashboard session | List your own API keys |
| POST | `/api/keys` | Dashboard session | Create a key; raw secret shown once |
| DELETE | `/api/keys/{id}` | Dashboard session | Revoke your own API key |

The API key management endpoints are dashboard/session endpoints, not public Bearer-token endpoints.


## Sandeep Storage API credentials

Create a Storage API Key and Storage Secret while signed in:

```http
POST /api/platform/storage/keys
Content-Type: application/json

{"name":"My application"}
```

The response contains `key.api_key` and `key.storage_secret`. Save the secret immediately; it is returned only once.

List key metadata (secrets are never returned):

```http
GET /api/platform/storage/keys
```

Revoke a credential:

```http
DELETE /api/platform/storage/keys/{id}
```

Use a generated credential on Storage API requests with both headers:

```http
X-Storage-API-Key: sst_live_...
X-Storage-Secret: sssec_live_...
```

Storage credentials are scoped to the account that created them. Keep the secret private and use HTTPS.
