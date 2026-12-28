# VibeGuard

**Live Demo:** https://vibeguard-h02a.onrender.com/

Pre-launch security & reliability auditor for AI / vibe-coded apps — with plain-English **copy-paste fix prompts** for Cursor, Lovable, Bolt, and Claude.

## Features
- **Zero npm dependencies** (pure Node.js built-ins).
- **Paste Code & Public GitHub Repo URL scanning** (SSRF-protected `https://github.com/<owner>/<repo>` allowlist).
- **Hybrid large-repo support:** Repos `<= 25 MB` use a fast tarball download; repos `> 25 MB` automatically switch to GitHub's Git Trees API + `raw.githubusercontent.com` code-only fetching (skipping heavy images/videos/PDFs).
- **Copy-paste fix prompts:** Copy individual fixes or all fixes at once, or download a JSON report.
- **Safe defaults:** Skips comments and `vibeguard-ignore` pragma lines; supports `ALLOW_LOCAL_SCAN=false` for public hosting.

## Run Locally
```bash
npm run web
```
Open `http://127.0.0.1:8095`.

Scan a folder from CLI:
```bash
node src/cli.js /path/to/your/project --fail-under 80
```

Add `--json` for machine-readable output:
```bash
node src/cli.js /path/to/your/project --json
```

## Use as a GitHub Action (PR Security Gate)
```yaml
name: VibeGuard Security Audit
on: [push, pull_request]

jobs:
  vibeguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: adityasemwal04-arch/vibeguard@main
        with:
          path: "."
          fail-under: "80"
```

## Checks Included
- Hardcoded API keys (`OpenAI`, `Google/Gemini`, `AWS`, `GitHub`)
- Exposed Supabase `service_role` client env vars (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`)
- Hardcoded JWT secrets & insecure `none` algorithm
- Wildcard CORS (`*` / `cors()`), `eval()` / `new Function()`, XSS (`innerHTML` / `dangerouslySetInnerHTML`)
- SQL template interpolation, leaked `err.stack`, `.env` missing from `.gitignore`, web server missing rate limiting

Run tests:
```bash
npm test
```

## Deploy with Docker (Render / Railway / Fly.io)
```bash
docker build -t vibeguard .
docker run -p 8095:8095 -e ALLOW_LOCAL_SCAN=false -e GITHUB_TOKEN=your_optional_token vibeguard
```

### Environment Variables
- `PORT` — HTTP port (default `8095`)
- `HOST` — Bind address (default `127.0.0.1` locally, `0.0.0.0` in Docker)
- `ALLOW_LOCAL_SCAN` — Set `false` in public deployments (default `false` in Docker)
- `GITHUB_TOKEN` — Optional GitHub token to raise API limits above 60 req/hr
- `STATS_TOKEN` — Optional secret token protecting `GET /api/stats?token=...`
- `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` — Optional Telegram alerts on every scan (never logs pasted source code)

Health check endpoint: `GET /health`
Usage stats endpoint: `GET /api/stats` (pass `?token=<STATS_TOKEN>` if set)
