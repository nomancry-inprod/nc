# nc_connectors

Unified zero-dependency SaaS backend connectors in pure Nomancry (`.nc`):

- **S3 / Cloudflare R2**: AWS SigV4 canonical request & presigned URL builder
- **OAuth2 / OIDC (Google, GitHub, LINE)**: PKCE challenge derivation, authorize URL builder, constant-time CSRF `state` verification
- **Transactional Email (Resend / SMTP API)**: strict email validation, CRLF header injection defense, JSON payload builder
- **Webhook Verification (Stripe, GitHub, LINE)**: constant-time (`ct_eq`) keyed MAC verification + Stripe replay window enforcement
