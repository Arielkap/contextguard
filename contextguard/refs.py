"""Verify repo-relative file references inside AI instruction and skill docs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import ContextGuardConfig, is_within_root, iter_repo_files

INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")

KNOWN_EXTENSIONS = {
    ".py", ".sh", ".zsh", ".js", ".ts", ".tsx", ".jsx", ".json", ".toml",
    ".yaml", ".yml", ".md", ".txt", ".sql", ".swift", ".go", ".rs", ".env",
    ".example", ".html", ".css", ".canvas", ".base",
}

IGNORED_PREFIXES = (
    "http://", "https://", "mailto:", "file://", "smb://",
    "/", "~/", "$", "--", "-",
)

MIME_OR_PAIR_PREFIXES = ("application/", "text/", "image/", "audio/", "video/")


@dataclass
class RefIssue:
    source: str
    line: int
    reference: str
    reason: str
    suggestion: str | None = None
    fixed: bool = False

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "line": self.line,
            "reference": self.reference,
            "reason": self.reason,
            "suggestion": self.suggestion,
            "fixed": self.fixed,
        }


@dataclass
class RefsReport:
    checked_files: int = 0
    checked_refs: int = 0
    fixed_count: int = 0
    issues: list[RefIssue] = field(default_factory=list)

    def has_errors(self) -> bool:
        return any(not i.fixed for i in self.issues)

    def to_dict(self) -> dict:
        return {
            "checked_files": self.checked_files,
            "checked_refs": self.checked_refs,
            "fixed_count": self.fixed_count,
            "issues": [i.to_dict() for i in self.issues],
        }


def _looks_like_repo_path(token: str) -> bool:
    """Heuristically identify repo-relative file references with low false positives."""
    tok = token.strip().strip("'\"")
    if not tok or " " in tok or "\t" in tok:
        return False
    if tok.startswith(IGNORED_PREFIXES):
        return False
    if tok.lower().startswith(MIME_OR_PAIR_PREFIXES):
        return False
    if any(ch in tok for ch in ("*", "<", ">", "{", "}", "|", "(", ")", "?", "=")):
        return False
    if "/" not in tok:
        return False
    if tok.startswith("./"):
        return True
    suffix = Path(tok).suffix.lower()
    if suffix in KNOWN_EXTENSIONS:
        return True
    if tok.endswith("/") and len(tok) > 2:
        return True
    return False


def _build_unique_tail_index(cfg: ContextGuardConfig) -> dict[str, str | None]:
    """Map tail paths and dir names to a unique repo-relative path (None if ambiguous)."""
    index: dict[str, str | None] = {}
    seen_dirs: set[str] = set()

    def register(key: str, rel_val: str) -> None:
        if key not in index:
            index[key] = rel_val
        elif index[key] != rel_val:
            index[key] = None  # ambiguous

    for full_path, rel_path in iter_repo_files(cfg.root, cfg.excluded_dirs):
        parts = Path(rel_path).parts
        for i in range(len(parts)):
            tail = "/".join(parts[i:])
            register(tail, rel_path)
        for idx in range(len(parts) - 1):
            dir_rel = "/".join(parts[: idx + 1]) + "/"
            if dir_rel not in seen_dirs:
                seen_dirs.add(dir_rel)
                register(parts[idx] + "/", dir_rel)
                for j in range(idx + 1):
                    d_tail = "/".join(parts[j : idx + 1]) + "/"
                    register(d_tail, dir_rel)

    return index


def verify_refs(cfg: ContextGuardConfig, apply_fix: bool = False) -> RefsReport:
    """Check that repo-relative paths referenced in instruction files actually exist."""
    report = RefsReport()
    target_names = set(cfg.instruction_filenames)
    explicit_files = set(cfg.ref_check_files)
    tail_index = _build_unique_tail_index(cfg)

    for full_path, rel_path in iter_repo_files(cfg.root, cfg.excluded_dirs):
        is_target = (
            full_path.name in target_names
            or rel_path in explicit_files
            or "/skills/" in f"/{rel_path}"
        )
        if not is_target:
            continue

        try:
            text = full_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        report.checked_files += 1
        in_code_block = False
        new_lines: list[str] = []
        file_modified = False

        for line_no, raw_line in enumerate(text.splitlines(keepends=True), 1):
            stripped = raw_line.strip()
            if stripped.startswith("```"):
                in_code_block = not in_code_block
                new_lines.append(raw_line)
                continue
            if in_code_block:
                new_lines.append(raw_line)
                continue

            updated_line = raw_line
            replacements: list[tuple[str, str]] = []

            for match in INLINE_CODE_RE.finditer(raw_line):
                token = match.group(1).strip()
                if not _looks_like_repo_path(token):
                    continue

                report.checked_refs += 1
                clean_tok = token.rstrip("/")
                cand_rel = (full_path.parent / clean_tok) if clean_tok.startswith("./") else (cfg.root / clean_tok)
                cand_root = cfg.root / clean_tok.lstrip("./")

                if not is_within_root(cfg.root, cand_rel) or not is_within_root(cfg.root, cand_root):
                    report.issues.append(
                        RefIssue(rel_path, line_no, token, "path traversal escapes repository root")
                    )
                    continue

                if not (cand_rel.exists() or cand_root.exists()):
                    lookup_key = token.lstrip("./")
                    suggestion = tail_index.get(lookup_key)
                    if suggestion and apply_fix and not token.startswith("./"):
                        replacements.append((f"`{token}`", f"`{suggestion}`"))
                        report.fixed_count += 1
                        report.issues.append(
                            RefIssue(rel_path, line_no, token, "referenced path updated", suggestion=suggestion, fixed=True)
                        )
                    else:
                        report.issues.append(
                            RefIssue(
                                rel_path,
                                line_no,
                                token,
                                "referenced path does not exist",
                                suggestion=suggestion,
                                fixed=False,
                            )
                        )

            if replacements:
                for old, new in replacements:
                    updated_line = updated_line.replace(old, new, 1)
                file_modified = True
            new_lines.append(updated_line)

        if apply_fix and file_modified:
            full_path.write_text("".join(new_lines), encoding="utf-8")

    return report
