# 🐕 Hallucination Watchdog

**Automated self-auditing for AI agent workspaces.**

AI agents hallucinate — they make up file paths, environment variables, URLs, and social media handles that don't exist. When those hallucinations land in config files or memory docs, they cause real failures downstream.

Hallucination Watchdog catches these errors before they cause damage.

## What It Checks

| Check | What it does |
|-------|-------------|
| 🐦 **Twitter Handles** | Verifies `@handles` in your watchlist actually exist on X |
| 📁 **File Paths** | Scans docs for referenced paths and confirms they exist on disk |
| 🔑 **Env Variables** | Cross-references `API_KEY`-style references against your actual `.env` |
| 🧠 **Memory Consistency** | Detects bloated memory files, duplicate entries, stale references |
| 🌐 **URLs** | HEAD-checks URLs in key docs for 404s and dead links |
| ⚙️ **CLI Tools** | Verifies expected command-line tools are installed |
| 🏥 **Services** | Checks systemd user services are running |

## Quick Start

```bash
# Clone
git clone https://github.com/mr-bernard-1969/hallucination-watchdog.git
cd hallucination-watchdog

# Copy and configure
cp config.example.json config.json
# Edit config.json with your workspace path, services, expected commands, etc.

# Run all checks
python3 watchdog.py --full

# Run specific checks
python3 watchdog.py --files --env --memory
python3 watchdog.py --urls
python3 watchdog.py --services

# Generate report
python3 watchdog.py --report
```

## Configuration

Copy `config.example.json` to `config.json` and customize:

```json
{
  "workspace": "~/.openclaw/workspace",
  "env_file": "~/.openclaw/.env",
  "report_dir": "./reports",
  "checks": {
    "twitter": {
      "enabled": true,
      "watchlist_file": "twitter-watchlist.json"
    },
    "file_paths": {
      "enabled": true,
      "skip_dirs": ["node_modules", ".git", "docs"],
      "skip_files": ["DESIGN.md", "README.md"]
    },
    "env_vars": {
      "enabled": true,
      "skip_dirs": ["node_modules", ".git", "docs"]
    },
    "memory": {
      "enabled": true,
      "max_lines": 300,
      "memory_file": "MEMORY.md",
      "facts_file": "memory/facts.md"
    },
    "urls": {
      "enabled": true,
      "max_checks": 20,
      "timeout": 10,
      "post_only_urls": []
    },
    "commands": {
      "enabled": true,
      "expected": ["python3", "node", "curl", "git", "jq"]
    },
    "services": {
      "enabled": true,
      "expected": []
    }
  }
}
```

## Automation (Cron)

Run daily to catch drift:

```bash
# Add to crontab
crontab -e

# Run at 6 AM daily, log output
0 6 * * * cd /path/to/hallucination-watchdog && python3 watchdog.py --full >> reports/cron.log 2>&1
```

Or if you're using OpenClaw:

```bash
openclaw cron add \
  --name hallucination-watchdog \
  --schedule "0 6 * * *" \
  --command "python3 /path/to/watchdog.py --full"
```

## Report Output

Reports are saved as JSON with full history tracking:

```json
{
  "timestamp": "2026-02-27T03:00:00Z",
  "findings": [
    {
      "severity": "critical",
      "category": "twitter",
      "message": "Handle @fake_account does NOT exist on X",
      "file": null,
      "line": null
    }
  ],
  "summary": {
    "critical": 1,
    "warning": 0,
    "info": 0
  }
}
```

Each run also appends a one-line summary to `reports/history.jsonl` for trend tracking.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Clean — no issues found |
| `1` | Warnings found (non-critical) |
| `2` | Critical hallucinations detected |

Use exit codes in CI/CD or cron to trigger alerts.

## How It Works

The watchdog scans your agent's workspace files (Markdown docs, shell scripts, config) and cross-references every claim against reality:

- **Path mentioned in a doc?** → Check `os.path.exists()`
- **Env var referenced?** → Check it's in `.env` or `os.environ`
- **URL in your notes?** → HTTP HEAD request
- **Twitter handle in a watchlist?** → X API lookup
- **Service name in config?** → `systemctl is-active`

It's deliberately simple — no ML, no embeddings, no inference. Just ground-truth verification. The best hallucination detector is `stat()`.

## Use Cases

- **OpenClaw agents** — run as a daily cron job to audit workspace integrity
- **Any AI-assisted codebase** — catch hallucinated imports, paths, or config references
- **Documentation hygiene** — find dead links and stale references in your docs
- **CI/CD** — add as a pre-deploy check to catch configuration drift

## Requirements

- Python 3.8+
- No dependencies (stdlib only)
- Optional: X/Twitter Bearer Token (for handle verification)
- Optional: systemd (for service health checks)

## License

MIT — do whatever you want with it.
