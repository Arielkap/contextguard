"""Markdown, WikiLink, Canvas, and frontmatter graph linter."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import ContextGuardConfig, is_within_root, iter_repo_files

WIKILINK_PATTERN = re.compile(r"(?<!!)\[\[([^\]\|]+)(?:\|([^\]]+))?\]\]")
WIKIEMBED_PATTERN = re.compile(r"!\[\[([^\]\|]+)(?:\|([^\]]+))?\]\]")
MDLINK_PATTERN = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)")
MDEMBED_PATTERN = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")
FRONTMATTER_PATTERN = re.compile(r"^---\s*\n(.*?)\n---\s*(?:\n|$)", re.DOTALL)


def slugify_heading(text: str) -> str:
    """Normalize a Markdown heading for anchor comparison."""
    return re.sub(r"[`*_~]", "", text).strip().lower()


def parse_simple_yaml(ytext: str) -> dict[str, str | list[str]]:
    """Parse flat YAML frontmatter (scalars and string lists) using stdlib only."""
    data: dict[str, str | list[str]] = {}
    cur_list_key: str | None = None
    for raw in ytext.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        if re.match(r"^\s*-\s+", raw) and cur_list_key:
            val = re.sub(r"^\s*-\s+", "", raw).strip().strip("\"'")
            existing = data[cur_list_key]
            if isinstance(existing, list):
                existing.append(val)
            continue
        cur_list_key = None
        if ":" in raw:
            k, v = raw.split(":", 1)
            k, v = k.strip(), v.strip()
            if not v:
                data[k] = []
                cur_list_key = k
            elif v.startswith("[") and v.endswith("]"):
                data[k] = [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()]
            else:
                data[k] = v.strip("\"'")
    return data


@dataclass
class GraphReport:
    """Results of scanning Markdown/Obsidian/Canvas files."""

    notes_count: int = 0
    resources_count: int = 0
    broken_links: list[dict[str, str | int]] = field(default_factory=list)
    orphans: list[str] = field(default_factory=list)
    unindexed: list[str] = field(default_factory=list)
    missing_frontmatter: list[str] = field(default_factory=list)
    schema_errors: list[str] = field(default_factory=list)
    traversal_errors: list[str] = field(default_factory=list)

    def has_errors(self, strict: bool = False) -> bool:
        if self.broken_links or self.traversal_errors or self.schema_errors:
            return True
        if strict:
            return bool(self.orphans or self.missing_frontmatter or self.unindexed)
        return False

    def to_dict(self) -> dict:
        return {
            "notes_count": self.notes_count,
            "resources_count": self.resources_count,
            "broken_links": self.broken_links,
            "orphans": self.orphans,
            "unindexed": self.unindexed,
            "missing_frontmatter": self.missing_frontmatter,
            "schema_errors": self.schema_errors,
            "traversal_errors": self.traversal_errors,
        }


class GraphAnalyzer:
    """Analyze internal links, embeds, canvases, orphans, and frontmatter."""

    def __init__(self, cfg: ContextGuardConfig):
        self.cfg = cfg
        self.root = cfg.root
        self.notes: dict[str, dict] = {}
        self.resources: dict[str, dict] = {}
        self.all_files_by_name: dict[str, list[str]] = {}
        self.slug_map: dict[str, list[str]] = {}
        self.report = GraphReport()

    def scan(self) -> GraphReport:
        """Walk the repository and run all graph checks."""
        for full_path, rel_path in iter_repo_files(self.root, self.cfg.excluded_dirs):
            fname_low = full_path.name.lower()
            self.all_files_by_name.setdefault(fname_low, []).append(rel_path)

            if full_path.suffix.lower() == ".md":
                stem = full_path.stem.lower()
                try:
                    content = full_path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue

                fm_match = FRONTMATTER_PATTERN.match(content)
                fm_dict = parse_simple_yaml(fm_match.group(1)) if fm_match else {}
                headings: set[str] = set()
                in_code = False
                for rline in content.splitlines():
                    if rline.strip().startswith("```"):
                        in_code = not in_code
                        continue
                    if not in_code and rline.startswith("#"):
                        htext = re.sub(r"^#+\s*", "", rline).strip()
                        headings.add(slugify_heading(htext))

                self.notes[rel_path] = {
                    "path": full_path,
                    "rel_path": rel_path,
                    "stem": stem,
                    "content": content,
                    "headings": headings,
                    "frontmatter": fm_dict,
                    "outgoing_links": set(),
                    "incoming_links": set(),
                    "has_frontmatter": bool(fm_match),
                }
                self.slug_map.setdefault(stem, []).append(rel_path)

            elif full_path.suffix.lower() in (".canvas", ".base"):
                self.resources[rel_path] = {
                    "path": full_path,
                    "rel_path": rel_path,
                    "ext": full_path.suffix.lower(),
                    "incoming_links": set(),
                }
                self.slug_map.setdefault(fname_low, []).append(rel_path)
                if full_path.suffix.lower() == ".canvas":
                    self.slug_map.setdefault(full_path.stem.lower(), []).append(rel_path)

        self.report.notes_count = len(self.notes)
        self.report.resources_count = len(self.resources)
        self._validate_frontmatter()
        self._analyze_links()
        self._analyze_canvases()
        self._analyze_structure()
        return self.report

    def _validate_frontmatter(self) -> None:
        required = set(self.cfg.required_frontmatter)
        if not required:
            return
        for rel_path, data in sorted(self.notes.items()):
            if data["path"].name in self.cfg.orphan_excludes:
                continue
            if not data["has_frontmatter"]:
                self.report.missing_frontmatter.append(rel_path)
                continue
            fm = data["frontmatter"]
            missing = sorted(required - set(fm.keys()))
            if missing:
                self.report.schema_errors.append(f"{rel_path}: missing YAML keys {missing}")

    def _record_link(self, source_rel: str, resolved_rel: str) -> None:
        if resolved_rel == source_rel:
            return
        self.notes[source_rel]["outgoing_links"].add(resolved_rel)
        if resolved_rel in self.notes:
            self.notes[resolved_rel]["incoming_links"].add(source_rel)
        elif resolved_rel in self.resources:
            self.resources[resolved_rel]["incoming_links"].add(source_rel)

    def _analyze_links(self) -> None:
        for rel_path, data in sorted(self.notes.items()):
            in_code_block = False
            for line_no, raw_line in enumerate(data["content"].splitlines(), 1):
                if raw_line.strip().startswith("```"):
                    in_code_block = not in_code_block
                    continue
                if in_code_block:
                    continue

                line = re.sub(r"`[^`]*`", " ", raw_line)

                for match in WIKILINK_PATTERN.finditer(line):
                    target_raw = match.group(1).strip()
                    parts = target_raw.split("#", 1)
                    clean_target = parts[0].strip()
                    anchor = parts[1].strip() if len(parts) > 1 else None

                    if ".." in Path(clean_target).parts and not is_within_root(
                        self.root, (self.root / Path(rel_path).parent / clean_target)
                    ):
                        self.report.traversal_errors.append(f"{rel_path}:{line_no} escapes root: {target_raw}")
                        continue

                    resolved = self._resolve_target(clean_target) if clean_target else rel_path
                    if resolved:
                        self._record_link(rel_path, resolved)
                        if anchor and resolved in self.notes:
                            asg = slugify_heading(anchor.split("^")[0])
                            if asg and asg not in self.notes[resolved]["headings"]:
                                self.report.broken_links.append(
                                    {"source": rel_path, "line": line_no, "raw": target_raw, "type": "BrokenAnchor"}
                                )
                    else:
                        self.report.broken_links.append(
                            {"source": rel_path, "line": line_no, "raw": target_raw, "type": "WikiLink"}
                        )

                for match in WIKIEMBED_PATTERN.finditer(line):
                    t_raw = match.group(1).split("#")[0].strip()
                    if t_raw and not self._resolve_asset_or_target(t_raw, rel_path):
                        self.report.broken_links.append(
                            {"source": rel_path, "line": line_no, "raw": t_raw, "type": "WikiEmbed"}
                        )

                for match in MDLINK_PATTERN.finditer(line):
                    url = match.group(2).strip()
                    if url.startswith(("http://", "https://", "mailto:", "#", "data:")):
                        continue
                    clean_url = url.split("#")[0].split("?")[0].strip()
                    if not clean_url:
                        continue
                    cand = self.root / Path(rel_path).parent / clean_url
                    if not is_within_root(self.root, cand):
                        self.report.traversal_errors.append(f"{rel_path}:{line_no} escapes root: {url}")
                        continue
                    if not clean_url.endswith((".md", ".canvas", ".base")):
                        continue
                    resolved = self._resolve_md_link(clean_url, rel_path)
                    if resolved:
                        self._record_link(rel_path, resolved)
                    else:
                        self.report.broken_links.append(
                            {"source": rel_path, "line": line_no, "raw": url, "type": "MarkdownLink"}
                        )

                for match in MDEMBED_PATTERN.finditer(line):
                    url = match.group(2).strip()
                    if url.startswith(("http://", "https://", "data:")):
                        continue
                    clean_url = url.split("?")[0].strip()
                    cand = self.root / Path(rel_path).parent / clean_url
                    if not is_within_root(self.root, cand):
                        self.report.traversal_errors.append(f"{rel_path}:{line_no} escapes root: {url}")
                        continue
                    if not self._resolve_asset_or_target(clean_url, rel_path):
                        self.report.broken_links.append(
                            {"source": rel_path, "line": line_no, "raw": url, "type": "ImageEmbed"}
                        )

    def _analyze_canvases(self) -> None:
        for rel_path, rdata in sorted(self.resources.items()):
            if rdata["ext"] != ".canvas":
                continue
            try:
                cdata = json.loads(rdata["path"].read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                self.report.broken_links.append(
                    {"source": rel_path, "line": 1, "raw": f"JSON error: {exc}", "type": "CanvasJSON"}
                )
                continue

            for node in cdata.get("nodes", []):
                if node.get("type") == "file":
                    fref = str(node.get("file", "")).strip()
                    target_path = self.root / fref
                    if not fref or not is_within_root(self.root, target_path) or not target_path.exists():
                        self.report.broken_links.append(
                            {"source": rel_path, "line": 1, "raw": fref, "type": "CanvasFileNode"}
                        )
                    elif fref in self.notes:
                        self.notes[fref]["incoming_links"].add(rel_path)

    def _resolve_asset_or_target(self, target: str, source_rel_path: str) -> bool:
        source_dir = self.root / Path(source_rel_path).parent
        rel_cand = source_dir / target
        root_cand = self.root / target.lstrip("/")
        if (is_within_root(self.root, rel_cand) and rel_cand.exists()) or (
            is_within_root(self.root, root_cand) and root_cand.exists()
        ):
            return True
        if Path(target).name.lower() in self.all_files_by_name:
            return True
        return self._resolve_target(target) is not None

    def _resolve_target(self, target: str) -> str | None:
        target_norm = target.replace("\\", "/").strip().lower()
        if target_norm.endswith((".canvas", ".base")):
            for p in self.resources:
                if p.lower() == target_norm or Path(p).name.lower() == Path(target_norm).name:
                    return p
            return None

        if target_norm.endswith(".md"):
            target_norm = target_norm[:-3]

        base_slug = Path(target_norm).name
        if base_slug in self.slug_map:
            candidates = self.slug_map[base_slug]
            if len(candidates) == 1:
                return candidates[0]
            for cand in candidates:
                if cand.lower().endswith(target_norm + ".md") or cand.lower() == target_norm:
                    return cand
            return candidates[0]

        direct_path = target_norm + ".md"
        for p in self.notes:
            if p.lower() == direct_path:
                return p
        return None

    def _resolve_md_link(self, target_url: str, source_rel_path: str) -> str | None:
        source_dir = Path(source_rel_path).parent
        norm_resolved = Path(os.path.normpath((source_dir / target_url).as_posix())).as_posix()
        if norm_resolved in self.notes or norm_resolved in self.resources:
            return norm_resolved
        return self._resolve_target(Path(target_url).name)

    def _analyze_structure(self) -> None:
        index_rel = self.cfg.index_file
        indexed_targets = (
            self.notes[index_rel]["outgoing_links"]
            if index_rel and index_rel in self.notes
            else set()
        )

        for rel_path, data in sorted(self.notes.items()):
            name = Path(rel_path).name
            if name in self.cfg.orphan_excludes or name in self.cfg.instruction_filenames:
                continue
            if len(data["incoming_links"]) == 0:
                self.report.orphans.append(rel_path)

            if index_rel and rel_path != index_rel:
                if any(marker in f"/{rel_path}" for marker in self.cfg.archive_markers):
                    continue
                if rel_path not in indexed_targets:
                    self.report.unindexed.append(rel_path)

        for rel_path, rdata in sorted(self.resources.items()):
            if len(rdata["incoming_links"]) == 0:
                self.report.orphans.append(rel_path)
