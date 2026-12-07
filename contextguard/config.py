"""Configuration loading and path-containment helpers for ContextGuard."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator


DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".obsidian",
    ".trash",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".build",
    ".swiftpm",
    "dist",
    "build",
}

DEFAULT_INSTRUCTION_PATTERNS = [
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    "SKILL.md",
    "MEMORY.md",
    "FAST_MAP.md",
]


@dataclass
class ContextGuardConfig:
    """Runtime configuration loaded from .contextguard.json or defaults."""

    root: Path
    excluded_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_EXCLUDED_DIRS))
    index_file: str | None = None
    required_frontmatter: list[str] = field(default_factory=list)
    orphan_excludes: set[str] = field(
        default_factory=lambda: {
            "README.md",
            "INDEX.md",
            "MEMORY.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            "CODE_OF_CONDUCT.md",
        }
    )
    archive_markers: list[str] = field(default_factory=lambda: ["/archive/", "/audits/"])
    always_loaded_warn_tokens: int = 2500
    total_always_loaded_warn_tokens: int = 5000
    skill_warn_tokens: int = 1500
    stale_days: int = 180
    ip_whitelist: set[str] = field(
        default_factory=lambda: {
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "255.255.255.0",
            "8.8.8.8",
            "1.1.1.1",
        }
    )
    email_whitelist: set[str] = field(
        default_factory=lambda: {
            "noreply.github.com",
            "example.com",
            "example.org",
            "test.com",
            "domain.com",
            "localhost",
            "w3.org",
        }
    )
    instruction_filenames: set[str] = field(default_factory=lambda: set(DEFAULT_INSTRUCTION_PATTERNS))
    ref_check_files: list[str] = field(default_factory=list)


def load_config(root: Path, config_path: Path | None = None) -> ContextGuardConfig:
    """Load configuration from .contextguard.json if present."""
    resolved_root = root.resolve()
    cfg = ContextGuardConfig(root=resolved_root)
    candidate = config_path if config_path else resolved_root / ".contextguard.json"
    if not candidate.is_file():
        return cfg

    data = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config at {candidate} must be a JSON object")

    if "excluded_dirs" in data:
        cfg.excluded_dirs = set(DEFAULT_EXCLUDED_DIRS) | {str(x) for x in data["excluded_dirs"]}
    if data.get("index_file"):
        cfg.index_file = str(data["index_file"]).lstrip("/")
    if "required_frontmatter" in data:
        cfg.required_frontmatter = [str(x) for x in data["required_frontmatter"]]
    if "orphan_excludes" in data:
        cfg.orphan_excludes = {str(x) for x in data["orphan_excludes"]}
    if "archive_markers" in data:
        cfg.archive_markers = [str(x) for x in data["archive_markers"]]
    if "always_loaded_warn_tokens" in data:
        cfg.always_loaded_warn_tokens = int(data["always_loaded_warn_tokens"])
    if "total_always_loaded_warn_tokens" in data:
        cfg.total_always_loaded_warn_tokens = int(data["total_always_loaded_warn_tokens"])
    if "skill_warn_tokens" in data:
        cfg.skill_warn_tokens = int(data["skill_warn_tokens"])
    if "stale_days" in data:
        cfg.stale_days = int(data["stale_days"])
    if "ip_whitelist" in data:
        cfg.ip_whitelist = set(cfg.ip_whitelist) | {str(x) for x in data["ip_whitelist"]}
    if "email_whitelist" in data:
        cfg.email_whitelist = set(cfg.email_whitelist) | {str(x) for x in data["email_whitelist"]}
    if "instruction_filenames" in data:
        cfg.instruction_filenames = {str(x) for x in data["instruction_filenames"]}
    if "ref_check_files" in data:
        cfg.ref_check_files = [str(x) for x in data["ref_check_files"]]

    return cfg


def is_within_root(root: Path, candidate: Path) -> bool:
    """Return True if candidate resolves inside root (blocks ../ and symlink escapes)."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_cand = candidate.resolve(strict=False)
        return resolved_cand == resolved_root or resolved_cand.is_relative_to(resolved_root)
    except OSError:
        return False


def iter_repo_files(root: Path, excluded_dirs: Iterable[str]) -> Iterator[tuple[Path, str]]:
    """Safely walk root without following symlinks or escaping root."""
    excluded = set(excluded_dirs)
    resolved_root = root.resolve()

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in excluded and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            if full_path.is_symlink() or not is_within_root(resolved_root, full_path):
                continue
            rel = full_path.relative_to(resolved_root).as_posix()
            yield full_path, rel
