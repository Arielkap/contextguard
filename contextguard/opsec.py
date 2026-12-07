"""OPSEC and secret-leak scanner for AI context repositories and git hooks."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .config import ContextGuardConfig, iter_repo_files

FORBIDDEN_FILES = [
    re.compile(r"(^|/)\.env(\.[a-zA-Z0-9_-]+)?$"),
    re.compile(r".*\.(pem|key|pfx|p12|pkcs12)$"),
    re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$"),
    re.compile(r"(^|/)credentials\.json$"),
    re.compile(r"(^|/)service-account.*\.json$"),
]

SAFE_ENV_TEMPLATES = (".env.example", ".env.sample", ".env.template")

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".pdf",
    ".dmg", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z",
    ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".m4a",
    ".db", ".sqlite", ".sqlite3", ".bin", ".o", ".a", ".so", ".dylib",
    ".pyc", ".pyo", ".woff", ".woff2", ".ttf", ".otf", ".swiftdoc", ".swiftmodule",
}

DOC_TEST_IP_PREFIXES = ("127.", "192.0.2.", "198.51.100.", "203.0.113.")

SECRET_PATTERNS = [
    ("Private Key Header", re.compile(r"-----BEGIN\s+[A-Z\s]*PRIVATE\s+KEY-----")),
    ("GitHub Token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Telegram Bot Token", re.compile(r"\b[0-9]{8,10}:[a-zA-Z0-9_-]{35}\b")),
    ("OpenAI / Anthropic API Key", re.compile(r"\b(sk-[a-zA-Z0-9]{20,}|sk-ant-[a-zA-Z0-9_-]{20,})\b")),
    (
        "Hardcoded Secret Assignment",
        re.compile(r"(?i)\b(password|passwd|api_key|secret_key|auth_token)\s*=\s*['\"][^'\"]{6,}['\"]"),
    ),
]

IP_REGEX = re.compile(r"\b((?:[0-9]{1,3}\.){3}[0-9]{1,3})\b")
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
DUMMY_MARKERS = ("example", "dummy", "placeholder", "xxx", "your_", "sample")


@dataclass
class OpsecFinding:
    file_path: str
    line: int
    message: str

    def to_dict(self) -> dict:
        return {"file": self.file_path, "line": self.line, "message": self.message}


@dataclass
class OpsecReport:
    mode: str
    findings: list[OpsecFinding] = field(default_factory=list)

    def has_errors(self) -> bool:
        return bool(self.findings)

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def check_line(line_content: str, cfg: ContextGuardConfig) -> list[str]:
    """Scan one text line for secrets, private keys, non-whitelisted IPs, or personal emails."""
    if "opsec-ignore" in line_content or "nosec" in line_content:
        return []

    violations: list[str] = []
    lower_line = line_content.lower()

    for name, pattern in SECRET_PATTERNS:
        if pattern.search(line_content):
            if any(marker in lower_line for marker in DUMMY_MARKERS):
                continue
            violations.append(f"{name} detected")

    for match in IP_REGEX.finditer(line_content):
        ip = match.group(1)
        if not is_valid_ipv4(ip):
            continue
        if ip in cfg.ip_whitelist or ip.startswith(DOC_TEST_IP_PREFIXES):
            continue
        if any(ver in lower_line for ver in ("version", "v1.", "v2.", ">=", "==")):
            continue
        violations.append(f"Hardcoded IPv4 detected: {ip}")

    for match in EMAIL_REGEX.finditer(line_content):
        email = match.group(0).lower()
        domain = email.split("@")[-1]
        if any(wl in domain for wl in cfg.email_whitelist):
            continue
        if any(dummy in email for dummy in ("user@", "email@", "test@", "sample@")):
            continue
        violations.append(f"Email detected: {email}")

    return violations


def _is_forbidden_file(rel_path: str) -> bool:
    name = Path(rel_path).name
    if name in SAFE_ENV_TEMPLATES:
        return False
    return any(pat.search(rel_path) for pat in FORBIDDEN_FILES)


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def scan_directory(cfg: ContextGuardConfig, tracked_only: bool = False) -> OpsecReport:
    """Scan non-excluded text files in cfg.root (or git-tracked files when tracked_only=True)."""
    report = OpsecReport(mode="git-tracked" if tracked_only else "directory")
    if tracked_only:
        tracked = [f.strip() for f in _run_git(cfg.root, ["ls-files"]).splitlines() if f.strip()]
        candidates = [(cfg.root / rel, rel) for rel in tracked]
    else:
        candidates = list(iter_repo_files(cfg.root, cfg.excluded_dirs))

    for full_path, rel_path in candidates:
        if not full_path.is_file():
            continue
        if _is_forbidden_file(rel_path):
            report.findings.append(OpsecFinding(rel_path, 0, f"Forbidden sensitive file: {rel_path}"))
            continue
        if _is_binary_file(full_path):
            continue
        try:
            text = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_no, line in enumerate(text.splitlines(), 1):
            for msg in check_line(line, cfg):
                report.findings.append(OpsecFinding(rel_path, line_no, msg))
    return report


def _run_git(root: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def _analyze_diff(diff_output: str, changed_files: list[str], cfg: ContextGuardConfig) -> list[OpsecFinding]:
    findings: list[OpsecFinding] = []
    for rel in changed_files:
        if _is_forbidden_file(rel):
            findings.append(OpsecFinding(rel, 0, f"Forbidden file staged/pushed: {rel}"))

    current_file = ""
    current_line = 0
    for line in diff_output.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if line.startswith("@@"):
            m = re.search(r"\+([0-9]+)", line)
            if m:
                current_line = int(m.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            for msg in check_line(line[1:], cfg):
                findings.append(OpsecFinding(current_file, current_line, msg))
            current_line += 1
    return findings


def scan_git_staged(cfg: ContextGuardConfig) -> OpsecReport:
    """Scan staged git diff (pre-commit mode)."""
    changed = [f.strip() for f in _run_git(cfg.root, ["diff", "--cached", "--name-only"]).splitlines() if f.strip()]
    diff = _run_git(cfg.root, ["diff", "--cached", "-U0"])
    return OpsecReport(mode="git-staged", findings=_analyze_diff(diff, changed, cfg))


def scan_git_push(cfg: ContextGuardConfig, push_refs: list[str] | None = None) -> OpsecReport:
    """Scan outgoing git commits (pre-push mode)."""
    findings: list[OpsecFinding] = []
    lines = [line.strip() for line in (push_refs or []) if line.strip()]
    if not lines:
        changed = [
            f.strip()
            for f in _run_git(cfg.root, ["diff", "--name-only", "origin/HEAD..HEAD"]).splitlines()
            if f.strip()
        ]
        diff = _run_git(cfg.root, ["diff", "origin/HEAD..HEAD", "-U0"])
        return OpsecReport(mode="git-push", findings=_analyze_diff(diff, changed, cfg))

    for s_line in lines:
        parts = s_line.split()
        if len(parts) < 4:
            continue
        _l_ref, l_sha, _r_ref, r_sha = parts[:4]
        if set(l_sha) == {"0"}:
            continue
        if set(r_sha) == {"0"}:
            changed = [
                f.strip()
                for f in _run_git(cfg.root, ["diff-tree", "--no-commit-id", "--name-only", "-r", l_sha]).splitlines()
                if f.strip()
            ]
            diff = _run_git(cfg.root, ["show", l_sha, "-U0"])
        else:
            changed = [
                f.strip()
                for f in _run_git(cfg.root, ["diff", "--name-only", f"{r_sha}..{l_sha}"]).splitlines()
                if f.strip()
            ]
            diff = _run_git(cfg.root, ["diff", f"{r_sha}..{l_sha}", "-U0"])
        findings.extend(_analyze_diff(diff, changed, cfg))
    return OpsecReport(mode="git-push", findings=findings)
