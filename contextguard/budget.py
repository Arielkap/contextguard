"""Instruction bloat and context-window budget analyzer."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import ContextGuardConfig, iter_repo_files

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+)$")
LOCAL_HOME_PATH_RE = re.compile(r"(?:^|[\s`('\"])(/(?:Users|home)/[A-Za-z0-9._-]+/[^\s`'\")]+)")


def estimate_tokens(text: str) -> int:
    """Deterministic ~4 chars/token estimate (no external tokenizer dependency)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


@dataclass
class InstructionFileStat:
    rel_path: str
    kind: str  # "always_loaded" or "on_demand"
    bytes_size: int
    lines: int
    est_tokens: int
    age_days: int
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rel_path": self.rel_path,
            "kind": self.kind,
            "bytes": self.bytes_size,
            "lines": self.lines,
            "est_tokens": self.est_tokens,
            "age_days": self.age_days,
            "warnings": self.warnings,
        }


@dataclass
class BudgetReport:
    files: list[InstructionFileStat] = field(default_factory=list)
    total_always_loaded_tokens: int = 0
    total_on_demand_tokens: int = 0
    warnings: list[str] = field(default_factory=list)

    def has_warnings(self) -> bool:
        return bool(self.warnings or any(f.warnings for f in self.files))

    def to_dict(self) -> dict:
        return {
            "total_always_loaded_tokens": self.total_always_loaded_tokens,
            "total_on_demand_tokens": self.total_on_demand_tokens,
            "warnings": self.warnings,
            "files": [f.to_dict() for f in self.files],
        }


def analyze_budget(cfg: ContextGuardConfig) -> BudgetReport:
    """Measure instruction/skill files and flag context bloat or stale rules."""
    report = BudgetReport()
    now = time.time()

    for full_path, rel_path in iter_repo_files(cfg.root, cfg.excluded_dirs):
        name = full_path.name
        is_skill = name == "SKILL.md" or "/skills/" in f"/{rel_path}"
        is_instruction = name in cfg.instruction_filenames or is_skill
        if not is_instruction:
            continue

        try:
            text = full_path.read_text(encoding="utf-8")
            stat = full_path.stat()
        except (OSError, UnicodeDecodeError):
            continue

        kind = "on_demand" if is_skill else "always_loaded"
        tokens = estimate_tokens(text)
        age_days = max(0, int((now - stat.st_mtime) / 86400))
        file_warnings: list[str] = []

        seen_headings: dict[str, int] = {}
        in_code = False
        has_local_home = False
        for line_no, raw_line in enumerate(text.splitlines(), 1):
            if raw_line.strip().startswith("```"):
                in_code = not in_code
                continue
            if not in_code:
                hm = HEADING_RE.match(raw_line.strip())
                if hm:
                    norm_h = re.sub(r"[`*_~]", "", hm.group(2)).strip().lower()
                    if norm_h in seen_headings:
                        file_warnings.append(
                            f"duplicate heading '{hm.group(2).strip()}' (lines {seen_headings[norm_h]} and {line_no})"
                        )
                    else:
                        seen_headings[norm_h] = line_no
            if not has_local_home and "opsec-ignore" not in raw_line and LOCAL_HOME_PATH_RE.search(raw_line):
                has_local_home = True
                file_warnings.append(
                    f"contains machine-specific home path (line {line_no}); use repo-relative paths for portability"
                )

        if kind == "always_loaded" and tokens > cfg.always_loaded_warn_tokens:
            file_warnings.append(
                f"exceeds always-loaded budget ({tokens} > {cfg.always_loaded_warn_tokens} est. tokens); split into skills"
            )
        elif kind == "on_demand" and tokens > cfg.skill_warn_tokens:
            file_warnings.append(
                f"skill too large ({tokens} > {cfg.skill_warn_tokens} est. tokens); trim or move details to references/"
            )

        if age_days > cfg.stale_days:
            file_warnings.append(
                f"untouched for {age_days} days (> {cfg.stale_days}d); audit for pruning"
            )

        if kind == "always_loaded":
            report.total_always_loaded_tokens += tokens
        else:
            report.total_on_demand_tokens += tokens

        report.files.append(
            InstructionFileStat(
                rel_path=rel_path,
                kind=kind,
                bytes_size=len(text.encode("utf-8")),
                lines=len(text.splitlines()),
                est_tokens=tokens,
                age_days=age_days,
                warnings=file_warnings,
            )
        )

    if report.total_always_loaded_tokens > cfg.total_always_loaded_warn_tokens:
        report.warnings.append(
            f"total always-loaded instruction footprint ({report.total_always_loaded_tokens} est. tokens) "
            f"exceeds {cfg.total_always_loaded_warn_tokens}; risk of context rot"
        )

    return report
