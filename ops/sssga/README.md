# SSS Global Apex stack (`openwa-sssga`)

A second, separate OpenWA at <https://whatsapp.sssglobalapex.com> for the SSS Global Apex and Revaticraft WhatsApp numbers only.

**Rule: never connect these numbers to `wa.sudiptadhara.in` or any other address of the owner's own instance.** The owner's numbers are never connected here either.

It is separate because one OpenWA instance cannot keep numbers apart: one database, one admin dashboard, shared webhooks and backups. This stack runs the API image and its own MCP OAuth gateway, with its own database, volumes, network and keys. It has no a2a-router, watchdog, Redis or Docker socket, and nothing in it points at the owner's systems. The two stacks share the NUC, the db.lan server and the images.

## Files

`stack.yml` is generated: after an upstream merge or a change to `stack.override.yml`, run `./ops/sssga/generate-stack.sh` and commit the result. `node --test ops/sssga/*.test.mjs` checks the separation.

## Prerequisites (GuardianAI)

- Volume: `docker volume create openwa_sssga-data` on the NUC. It is external, so the deploy fails without it.
- Database: `openwa_sssga` on db.lan, owned by `openwa_sssga_user`.
- Stack Env, all generated new for this stack and never copied from `openwa-prod`:
  - `DATABASE_PASSWORD`
  - `API_MASTER_KEY` (at least 32 characters; it becomes the first admin key)
  - `API_KEY_PEPPER` (set before the first boot and never change it: stored API keys stop working)
  - `TRUSTED_PROXIES` (optional, not a secret: the `openwa-sssga-network` subnet, where the gateway sits, and the reverse proxy's address, so rate limits count real clients)
- Nginx Proxy Manager host: `whatsapp.sssglobalapex.com` to `192.168.10.118:2787`, WebSocket support on, Let's Encrypt certificate, force SSL.

`BOOTSTRAP_KEY_FILE` can stay unset: the key file is then `/app/data/.api-key`.

## First deploy

1. Create the volume and set the Stack Env.
2. Create the Portainer Git stack `openwa-sssga` on endpoint 11, `refs/heads/main`, path `ops/sssga/stack.yml`.
3. Check `http://192.168.10.118:2787/api/health/ready` answers 200.
4. Add the proxy host, then check <https://whatsapp.sssglobalapex.com/api/health/ready>.
5. Sign in to the dashboard with the `API_MASTER_KEY` value.

CI does not deploy this stack. To update it, redeploy it in Portainer with "re-pull image".

## Pairing a number (owner)

Do this once per SSS Global Apex or Revaticraft number.

1. Open <https://whatsapp.sssglobalapex.com>. Check the address before going on: pair on this site only.
2. Sign in, open **Sessions**, create a session named after the number's use, and start it.
3. On that phone: WhatsApp, **Linked devices**, **Link a device**, then scan the QR code.
4. Wait for the session to show `ready`.

Sessions reconnect by themselves after a redeploy (`AUTO_START_SESSIONS=true`).

## MCP connector

URL: <https://whatsapp.sssglobalapex.com/mcp>. Sign in with an API key of **this** instance only, never one of the owner's.

The `mcp-oauth-gateway` service answers the OAuth routes and holds the published port; the API publishes none. Its state is in its own volume, `openwa_sssga-mcp-oauth-gateway-data`, created by the deploy. Losing it only signs clients out, so it needs no backup.

## ERPNext network

`openwa-sssga-erpnext` is a separate, external Docker network (subnet `10.201.41.0/29`, created by GuardianAI before the deploy, which fails without it). Only `openwa-sssga-mcp-oauth-gateway` and `erpnext-revaticraft-backend` join it: ERPNext RevatiCraft calls the gateway on it directly, so OpenWA sees ERPNext's real address, and the API key it uses can be limited to that subnet with `allowedIps`. The API container is not on it. Base URL for ERPNext: `http://openwa-sssga-mcp-oauth-gateway:2785`.

### ERPNext API keys

| Key name                     | May do                                     | Source address                                                 |
| ---------------------------- | ------------------------------------------ | -------------------------------------------------------------- |
| `erpnext-revaticraft-viewer` | read messages and media of the SSS session | ERPNext backend's address only                                 |
| `erpnext-leads-read`         | the same                                   | `10.201.41.4` only, reserved for ERPNext's `queue-long` worker |

Both are `viewer` keys limited to the one session, with every capability except `messages:read` blocked, and expire in December 2027. Session routes and `allowedSessions` take the session id, never its name.

## Health

`https://whatsapp.sssglobalapex.com/api/health/ready` (LAN: `http://192.168.10.118:2787/api/health/ready`). It does not say whether each number is connected; the dashboard does.

## Backups

Back up both, and keep the copies apart from the owner's:

- Postgres database `openwa_sssga` (the db.lan nightly dump list).
- Volume `openwa_sssga-data`: WhatsApp logins, media, plugins and `main.sqlite` (API keys and audit log). Losing it means scanning every QR code again. Stop the container before copying it, so the copy is consistent.

A restore also needs the same `API_KEY_PEPPER`.
