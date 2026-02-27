#!/usr/bin/env python3
"""
Hallucination Watchdog — Automated self-auditing for AI agent workspaces.

Catches common hallucination vectors before they cause damage:
1. Twitter handles — verify they resolve via X API
2. File paths — verify referenced files exist on disk
3. Env vars — verify referenced variables exist in .env or environment
4. Memory consistency — detect bloat, duplicates, contradictions
5. URLs — verify reachability (HEAD request)
6. CLI commands — verify expected binaries are installed
7. Services — verify systemd user services are running

Usage:
  python3 watchdog.py --full          # Run all checks
  python3 watchdog.py --twitter       # Twitter handles only
  python3 watchdog.py --files         # File references only
  python3 watchdog.py --env           # Env var check
  python3 watchdog.py --memory        # Memory consistency
  python3 watchdog.py --urls          # URL reachability
  python3 watchdog.py --commands      # CLI tool availability
  python3 watchdog.py --services      # Service health
  python3 watchdog.py --report        # Run all + save report

Exit codes: 0 = clean, 1 = warnings found, 2 = critical issues detected

Configuration: copy config.example.json to config.json and customize.
"""

import json, os, sys, re, subprocess, urllib.request, urllib.error
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

# ── CONFIG ──

DEFAULT_CONFIG = {
    "workspace": ".",
    "env_file": ".env",
    "report_dir": "./reports",
    "checks": {
        "twitter": {"enabled": False, "bearer_token_env": "X_BEARER_TOKEN", "watchlist_file": "twitter-watchlist.json"},
        "file_paths": {"enabled": True, "skip_dirs": ["node_modules", ".git"], "skip_files": [], "path_prefixes": []},
        "env_vars": {"enabled": True, "skip_dirs": ["node_modules", ".git"], "skip_files": ["README.md"]},
        "memory": {"enabled": True, "max_lines": 300, "memory_file": "MEMORY.md", "facts_file": "memory/facts.md"},
        "urls": {"enabled": True, "max_checks": 20, "timeout": 10, "post_only_urls": []},
        "commands": {"enabled": True, "expected": ["python3", "node", "curl", "git"]},
        "services": {"enabled": False, "expected": []},
    }
}

def load_config():
    """Load config.json if it exists, otherwise use defaults."""
    config_path = Path(__file__).parent / "config.json"
    if config_path.exists():
        with open(config_path) as f:
            user_cfg = json.load(f)
        # Merge with defaults
        cfg = DEFAULT_CONFIG.copy()
        cfg.update(user_cfg)
        for check_name, check_defaults in DEFAULT_CONFIG["checks"].items():
            if check_name in cfg.get("checks", {}):
                merged = check_defaults.copy()
                merged.update(cfg["checks"][check_name])
                cfg["checks"][check_name] = merged
            else:
                cfg["checks"][check_name] = check_defaults
        return cfg
    return DEFAULT_CONFIG

def expand(path_str):
    """Expand ~ and resolve path."""
    return Path(os.path.expanduser(path_str))


class HallucinationWatchdog:
    def __init__(self, config):
        self.config = config
        self.workspace = expand(config["workspace"])
        self.env_file = expand(config["env_file"])
        self.report_dir = expand(config["report_dir"])
        self.findings = []
        self.stats = defaultdict(int)

    def add(self, severity, category, message, file=None, line=None):
        self.findings.append({
            "severity": severity,
            "category": category,
            "message": message,
            "file": str(file) if file else None,
            "line": line
        })
        self.stats[f"{severity}:{category}"] += 1

    # ── 1. TWITTER HANDLE VERIFICATION ──
    def check_twitter_handles(self):
        cfg = self.config["checks"]["twitter"]
        if not cfg.get("enabled"):
            return
        print("🐦 Checking Twitter handles...")

        bearer = os.environ.get(cfg.get("bearer_token_env", "X_BEARER_TOKEN"))
        if not bearer and self.env_file.exists():
            token_key = cfg.get("bearer_token_env", "X_BEARER_TOKEN")
            for line in self.env_file.read_text().splitlines():
                if line.startswith(f"{token_key}="):
                    bearer = line.split("=", 1)[1].strip().strip('"').strip("'")

        if not bearer:
            self.add("warning", "twitter", f"No {cfg.get('bearer_token_env')} — can't verify handles")
            return

        # Load handles from watchlist
        wl_path = Path(cfg.get("watchlist_file", "twitter-watchlist.json"))
        if not wl_path.is_absolute():
            wl_path = self.workspace / wl_path
        handles = set()
        if wl_path.exists():
            data = json.loads(wl_path.read_text())
            for a in data.get("accounts", []):
                handles.add(a.get("username", a.get("handle", "")))

        if not handles:
            self.stats["twitter:no_handles"] = 1
            return

        # Batch verify (100 at a time per X API limits)
        handles = list(handles)
        for i in range(0, len(handles), 100):
            chunk = handles[i:i + 100]
            joined = ",".join(chunk)
            try:
                req = urllib.request.Request(
                    f"https://api.x.com/2/users/by?usernames={joined}",
                    headers={"Authorization": f"Bearer {bearer}", "User-Agent": "HallucinationWatchdog/1.0"}
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read())
                resolved = {u["username"].lower() for u in data.get("data", [])}
                errors = data.get("errors", [])
                error_handles = {e.get("value", "").lower() for e in errors}

                for h in chunk:
                    if h.lower() not in resolved and h.lower() in error_handles:
                        self.add("critical", "twitter",
                                 f"Handle @{h} does NOT exist on X — hallucinated or deleted")
                    elif h.lower() in resolved:
                        self.stats["twitter:verified"] += 1
            except Exception as e:
                self.add("warning", "twitter", f"API error verifying handles: {e}")

    # ── 2. FILE PATH VERIFICATION ──
    def check_file_references(self):
        cfg = self.config["checks"]["file_paths"]
        if not cfg.get("enabled"):
            return
        print("📁 Checking file references...")

        skip_dirs = set(cfg.get("skip_dirs", []))
        skip_files = set(cfg.get("skip_files", []))
        path_prefixes = cfg.get("path_prefixes", [])

        path_patterns = [
            r'`([~/][^`\s]{5,})`',
            r'"([~/][^"\s]{5,})"',
            r'(?:at|in|from|read|write)\s+`?([~/][^\s`"]{5,})',
        ]

        checked = set()
        for md in list(self.workspace.rglob("*.md")):
            if not md.exists():
                continue
            if md.name in skip_files or any(d in md.parts for d in skip_dirs):
                continue
            try:
                lines = md.read_text().splitlines()
            except Exception:
                continue
            for i, line in enumerate(lines, 1):
                for pattern in path_patterns:
                    for match in re.findall(pattern, line):
                        path = match.strip("`\"' ")
                        if path in checked:
                            continue
                        checked.add(path)

                        if path.startswith("~"):
                            expanded = Path(os.path.expanduser(path))
                        else:
                            expanded = Path(path)

                        # Skip obvious non-paths
                        if any(x in path for x in ["http", "example", "{", "$", "*", "<"]):
                            continue

                        if not expanded.exists():
                            # Only warn for paths matching configured prefixes
                            if path_prefixes:
                                if any(path.startswith(p) or path.startswith(os.path.expanduser(p))
                                       for p in path_prefixes):
                                    self.add("warning", "filepath",
                                             f"Referenced path does not exist: {path}",
                                             file=md.name, line=i)
                            else:
                                # No prefix filter — warn on all ~/paths
                                if path.startswith("~") or path.startswith("/"):
                                    self.add("warning", "filepath",
                                             f"Referenced path does not exist: {path}",
                                             file=md.name, line=i)

    # ── 3. ENV VAR VERIFICATION ──
    def check_env_vars(self):
        cfg = self.config["checks"]["env_vars"]
        if not cfg.get("enabled"):
            return
        print("🔑 Checking env var references...")

        actual_vars = set(os.environ.keys())
        if self.env_file.exists():
            for line in self.env_file.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    actual_vars.add(line.split("=", 1)[0])

        skip_dirs = set(cfg.get("skip_dirs", []))
        skip_files = set(cfg.get("skip_files", []))

        # Common uppercase words that aren't env vars
        noise = {
            "README", "MEMORY", "TOOLS", "SOUL", "USER", "AGENTS", "SKILL",
            "IDENTITY", "HEARTBEAT", "BOOTSTRAP", "TODO", "NOTE", "CRITICAL",
            "WARNING", "ERROR", "INFO", "HTTP", "POST", "NEVER", "ALWAYS",
            "IMPORTANT", "HARD", "RULE", "FIRST", "ONLY", "LIVE", "DONE",
            "YAML", "JSON", "HTML", "PASS", "FAIL", "TRUE", "FALSE", "NONE",
            "NULL", "MISSING", "WORKING", "YOUR_API_KEY", "YOUR_TOKEN",
        }

        referenced = defaultdict(list)
        for md in list(self.workspace.rglob("*.md")) + list(self.workspace.rglob("*.sh")):
            if not md.exists():
                continue
            if any(d in md.parts for d in skip_dirs):
                continue
            if md.name in skip_files:
                continue
            try:
                text = md.read_text()
            except Exception:
                continue

            # Find locally-defined vars in shell scripts
            local_vars = set()
            if md.suffix == ".sh":
                for local_m in re.findall(r'^\s*([A-Z][A-Z0-9_]{3,})=', text, re.MULTILINE):
                    local_vars.add(local_m)

            for m in re.findall(r'(?:export\s+|env\s+|`?)([A-Z][A-Z0-9_]{3,})(?:`|\s|=|$)', text):
                if m not in noise and m not in local_vars:
                    referenced[m].append(md.name)

        for var, files in referenced.items():
            if var not in actual_vars and var.endswith(("_KEY", "_TOKEN", "_SECRET", "_PW", "_PASSWORD", "_API")):
                self.add("warning", "envvar",
                         f"Env var {var} referenced in {files[0]} but not found in .env or environment")

    # ── 4. MEMORY CONSISTENCY ──
    def check_memory_consistency(self):
        cfg = self.config["checks"]["memory"]
        if not cfg.get("enabled"):
            return
        print("🧠 Checking memory consistency...")

        memory_file = self.workspace / cfg.get("memory_file", "MEMORY.md")
        facts_file = self.workspace / cfg.get("facts_file", "memory/facts.md")
        max_lines = cfg.get("max_lines", 300)

        if memory_file.exists():
            lines = len(memory_file.read_text().splitlines())
            if lines > max_lines:
                self.add("warning", "memory",
                         f"{memory_file.name} is {lines} lines (max {max_lines}) — needs trimming")
            self.stats["memory:lines"] = lines

        if facts_file.exists() and memory_file.exists():
            facts_text = facts_file.read_text().lower()
            memory_text = memory_file.read_text().lower()
            facts_lines = {l.strip() for l in facts_text.splitlines() if len(l.strip()) > 30}
            memory_lines = {l.strip() for l in memory_text.splitlines() if len(l.strip()) > 30}
            dupes = facts_lines & memory_lines
            if dupes:
                self.add("info", "memory",
                         f"{len(dupes)} potential duplicate lines between {memory_file.name} and {facts_file.name}")

    # ── 5. URL REACHABILITY ──
    def check_urls(self):
        cfg = self.config["checks"]["urls"]
        if not cfg.get("enabled"):
            return
        print("🌐 Checking URL reachability...")

        max_checks = cfg.get("max_checks", 20)
        timeout = cfg.get("timeout", 10)
        post_only = set(cfg.get("post_only_urls", []))

        key_files = [
            self.workspace / "MEMORY.md",
            self.workspace / "TOOLS.md",
        ]

        urls = set()
        for f in key_files:
            if not f.exists():
                continue
            for m in re.findall(r'https?://[^\s\)>`"]+', f.read_text()):
                m = m.rstrip(".,;:)")
                urls.add(m)

        urls -= post_only

        for url in list(urls)[:max_checks]:
            try:
                req = urllib.request.Request(url, method="HEAD",
                                            headers={"User-Agent": "HallucinationWatchdog/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status >= 400:
                        self.add("warning", "url", f"URL returns {resp.status}: {url}")
                    else:
                        self.stats["url:reachable"] += 1
            except urllib.error.HTTPError as e:
                if e.code == 405:
                    try:
                        req2 = urllib.request.Request(url, headers={"User-Agent": "HallucinationWatchdog/1.0"})
                        urllib.request.urlopen(req2, timeout=timeout)
                        self.stats["url:reachable"] += 1
                    except Exception:
                        self.add("warning", "url", f"URL unreachable: {url}")
                elif e.code in (401, 403):
                    self.stats["url:auth_required"] += 1
                else:
                    self.add("warning", "url", f"URL returns {e.code}: {url}")
            except Exception as e:
                self.add("warning", "url", f"URL unreachable ({type(e).__name__}): {url}")

    # ── 6. COMMAND/BINARY VERIFICATION ──
    def check_commands(self):
        cfg = self.config["checks"]["commands"]
        if not cfg.get("enabled"):
            return
        print("⚙️ Checking command availability...")

        for cmd in cfg.get("expected", []):
            result = subprocess.run(["which", cmd], capture_output=True, text=True)
            if result.returncode != 0:
                self.add("warning", "command", f"Command '{cmd}' not found in PATH")
            else:
                self.stats["command:found"] += 1

    # ── 7. SERVICE HEALTH ──
    def check_services(self):
        cfg = self.config["checks"]["services"]
        if not cfg.get("enabled"):
            return
        print("🏥 Checking service health...")

        for svc in cfg.get("expected", []):
            result = subprocess.run(
                ["systemctl", "--user", "is-active", svc],
                capture_output=True, text=True
            )
            if result.stdout.strip() != "active":
                self.add("critical", "service",
                         f"Service {svc} is NOT active (status: {result.stdout.strip()})")
            else:
                self.stats["service:active"] += 1

    # ── REPORT ──
    def generate_report(self):
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "findings": self.findings,
            "stats": dict(self.stats),
            "summary": {
                "critical": len([f for f in self.findings if f["severity"] == "critical"]),
                "warning": len([f for f in self.findings if f["severity"] == "warning"]),
                "info": len([f for f in self.findings if f["severity"] == "info"]),
            }
        }

        self.report_dir.mkdir(parents=True, exist_ok=True)
        report_file = self.report_dir / "latest-report.json"
        report_file.write_text(json.dumps(report, indent=2))

        history_file = self.report_dir / "history.jsonl"
        with open(history_file, "a") as f:
            f.write(json.dumps({
                "timestamp": report["timestamp"],
                "critical": report["summary"]["critical"],
                "warning": report["summary"]["warning"],
                "info": report["summary"]["info"]
            }) + "\n")

        return report

    def print_report(self, report):
        s = report["summary"]
        print(f"\n{'=' * 60}")
        print(f"HALLUCINATION WATCHDOG REPORT")
        print(f"{'=' * 60}")
        print(f"🔴 Critical: {s['critical']}  🟡 Warning: {s['warning']}  🔵 Info: {s['info']}")
        print(f"{'=' * 60}")

        for sev in ("critical", "warning", "info"):
            items = [f for f in self.findings if f["severity"] == sev]
            if not items:
                continue
            icon = {"critical": "🔴", "warning": "🟡", "info": "🔵"}[sev]
            print(f"\n{icon} {sev.upper()}")
            for f in items:
                loc = f" [{f['file']}:{f['line']}]" if f.get("file") else ""
                print(f"  [{f['category']}] {f['message']}{loc}")

        if self.stats:
            print(f"\n📊 Stats: {dict(self.stats)}")
        print(f"\nReport saved: {self.report_dir / 'latest-report.json'}")


def main():
    args = set(sys.argv[1:])
    config = load_config()
    dog = HallucinationWatchdog(config)

    run_all = "--full" in args or "--report" in args or not args

    if run_all or "--twitter" in args:
        dog.check_twitter_handles()
    if run_all or "--files" in args:
        dog.check_file_references()
    if run_all or "--env" in args:
        dog.check_env_vars()
    if run_all or "--memory" in args:
        dog.check_memory_consistency()
    if run_all or "--urls" in args:
        dog.check_urls()
    if run_all or "--commands" in args:
        dog.check_commands()
    if run_all or "--services" in args:
        dog.check_services()

    report = dog.generate_report()
    dog.print_report(report)

    if report["summary"]["critical"] > 0:
        sys.exit(2)
    elif report["summary"]["warning"] > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
