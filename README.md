# Nginx & Caddy Hardener

**Zero-dependency security linter, quick-fix provider, and hardened reverse-proxy config generator for Nginx and Caddy in VS Code.**

Catch common web server misconfigurations before they hit production—missing HSTS, exposed server versions, weak TLS protocols, missing security headers, unthrottled proxies, and dangerous wildcard CORS policies—all without external runtime dependencies.

## Features

- **Automatic Activation**: Activates on `nginx.conf`, `*.conf`, `Caddyfile`, and `*.caddyfile` files.
- **Real-Time Security Auditing**: Audits on open, edit, save, and configuration changes with configurable per-rule toggles.
- **One-Click Quick Fixes**:
  - `NH001`: **Add `server_tokens off;`**
  - `NH002`: **Insert baseline security headers**
- **Hardened Config Generator**: Generate a production-ready reverse proxy config for Nginx or Caddy in seconds.
- **Audit Summary**: View a consolidated breakdown of Errors, Warnings, and Info findings in the Output panel.

## Security Rules

| Rule ID | Severity | Target | Description | Quick Fix |
| :--- | :--- | :--- | :--- | :--- |
| **NH001** | Warning | Nginx | Missing `server_tokens off;` — exposes server version in headers and error pages. | Yes |
| **NH002** | Warning | Nginx, Caddy | Missing baseline security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`). | Yes |
| **NH003** | Warning | Nginx, Caddy | Missing `Strict-Transport-Security` (HSTS) header on SSL/TLS or HTTPS blocks. | — |
| **NH004** | Info | Nginx | Missing rate limiting (`proxy_pass` configured without `limit_req`). | — |
| **NH005** | Error | Nginx, Caddy | Wildcard CORS (`Access-Control-Allow-Origin: *`) combined with `Access-Control-Allow-Credentials: true`. | — |
| **NH006** | Info | Nginx | Weak TLS protocols (`TLSv1` or `TLSv1.1`) enabled in `ssl_protocols`. | — |

## Hardened Config Generator

Run **`Nginx & Caddy Hardener: Generate Basic Config`** from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`):

1. Choose your server: **Nginx** or **Caddy**.
2. Choose the free baseline preset: **Reverse Proxy (HTTP -> localhost:3000)**.
3. Enter your domain name (e.g. `app.example.com`) and upstream port (e.g. `3000`).

A complete, hardened configuration file opens in a new editor ready to save, including:
- TLS 1.2 & TLS 1.3 only
- HSTS (`Strict-Transport-Security`)
- `server_tokens off;` (Nginx) / `-Server` (Caddy)
- Baseline security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
- `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Proto` proxy headers
- Timeouts and Gzip/Zstd compression

## Configuration

Toggle any rule ON or OFF in your VS Code `settings.json`:

```json
{
  "nginxCaddyHardener.rules.NH001": true,
  "nginxCaddyHardener.rules.NH002": true,
  "nginxCaddyHardener.rules.NH003": true,
  "nginxCaddyHardener.rules.NH004": true,
  "nginxCaddyHardener.rules.NH005": true,
  "nginxCaddyHardener.rules.NH006": true
}
```

## Commands

- `Nginx & Caddy Hardener: Generate Basic Config` — Launch the interactive hardened reverse-proxy config generator.
- `Nginx & Caddy Hardener: Show Summary` — Display audit counts and findings in the Output Channel and a notification.

## Pro Presets

Looking for specialized production templates? **Pro Presets** will be available in the upcoming Pro version, including:
- **REST API** with strict CORS and rate limiting
- **Next.js / SPA** with optimized static asset caching
- **Webhooks** with payload size and timeout tuning
- **Docker Upstream** with health-checked container proxying

## License

[MIT](LICENSE)
