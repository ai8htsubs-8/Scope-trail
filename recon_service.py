"""Browser adapter for ScopeTrail's basic reconnaissance module."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
LOOKUP_TIMEOUT = 15


def normalize_target(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a domain or hostname, such as example.com or localhost.")
    value = value.strip().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Enter a valid domain or hostname.") from None
    if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")):
        raise ValueError("Enter a hostname only, without a URL scheme, path, port, or spaces.")
    return value


def run_lookup(kind, target):
    """Keep slow WHOIS/network operations bounded without changing the source CLI."""
    try:
        process = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-X", f"pycache_prefix={ROOT / '.local' / 'pycache'}", str(Path(__file__).resolve()), "--worker"],
            input=json.dumps({"kind": kind, "target": target}),
            capture_output=True, text=True, encoding="utf-8", cwd=ROOT,
            timeout=LOOKUP_TIMEOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if process.returncode != 0:
            return {"status": "error", "result": f"{kind.upper()} lookup could not complete."}
        return json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        return {"status": "error", "result": f"{kind.upper()} lookup timed out after {LOOKUP_TIMEOUT} seconds. The lookup server may be unreachable."}
    except (OSError, ValueError):
        return {"status": "error", "result": f"{kind.upper()} lookup failed. Check the local Python environment."}


def run_recon(payload):
    if not isinstance(payload, dict):
        raise ValueError("Send a JSON object with a target hostname.")
    target = normalize_target(payload.get("target"))
    dns_enabled, whois_enabled = payload.get("dns", True), payload.get("whois", True)
    if not isinstance(dns_enabled, bool) or not isinstance(whois_enabled, bool):
        raise ValueError("DNS and WHOIS options must be true or false.")
    if not dns_enabled and not whois_enabled:
        raise ValueError("Select DNS, WHOIS, or both.")
    report = {"target": target, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "dns": {"status": "skipped", "result": "DNS lookup was not selected."},
              "whois": {"status": "skipped", "result": "WHOIS lookup was not selected."}}
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False
    if whois_enabled and (is_ip or "." not in target or target.endswith(".localhost")):
        report["whois"]["result"] = "Domain WHOIS is unavailable for IP addresses and local hostnames. Enter a registered domain for WHOIS."
        whois_enabled = False
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {kind: pool.submit(run_lookup, kind, target)
                for kind, enabled in (("dns", dns_enabled), ("whois", whois_enabled)) if enabled}
        for kind, job in jobs.items():
            report[kind] = job.result()
    lines = ["# ScopeTrail Basic Reconnaissance", "", f"Target: `{target}`",
             f"Generated: {report['generated_at']}", ""]
    for kind in ("dns", "whois"):
        result = report[kind]["result"].replace("```", "` ` `")
        lines.extend([f"## {kind.upper()}", "", f"Status: {report[kind]['status']}", "", "```text", result, "```", ""])
    report["markdown"] = "\n".join(lines)
    return report


def worker():
    # Only this fixed module executes; user input is passed as JSON, never shell code.
    from modules.recon import basic_recon
    payload = json.load(sys.stdin)
    kind, target = payload["kind"], normalize_target(payload["target"])
    functions = {"dns": basic_recon.perform_dns_lookup, "whois": basic_recon.perform_whois_lookup}
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = functions[kind](target)
    prefix = "DNS Lookup failed:" if kind == "dns" else "WHOIS Lookup failed:"
    status = "error" if result.startswith(prefix) else "ok"
    print(json.dumps({"status": status, "result": result}, ensure_ascii=False))


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    worker()
