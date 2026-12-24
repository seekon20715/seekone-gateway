# SeekOne Gateway (Vercel Free Hobby Edition)

Serverless Python gateway for SeekOne accounts, one-device binding and cloud sync.

- Entry: `api/index.py` (Vercel Python `BaseHTTPRequestHandler`)
- Persistence: SQLite snapshot stored in a private GitHub repository (`GITHUB_DB_REPO` / `GITHUB_DB_TOKEN`), restored on cold start and synced before each response.
- Required env: `ADMIN_TOKEN`, `CORS_ORIGINS`, `DEVICE_PEPPER`, `DB_PATH=/tmp/seekone_gateway.db`, `GITHUB_DB_REPO`, `GITHUB_DB_TOKEN`, `GITHUB_DB_PATH`, optional `ZHIPU_API_KEY`.
