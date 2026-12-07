![ContextGuard Banner](assets/hero-banner.png)

# ContextGuard

<img src="assets/logo.svg" width="64" align="right" alt="ContextGuard Logo" />

Zero-dependency Python (`3.10+` stdlib) linter for **Git-backed AI memory and instruction repositories** (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, Obsidian vaults, and project docs).

![ContextGuard CLI Preview](assets/cli-preview.png)

## Why?

As teams move AI memory out of locked vendor silos into Markdown + Git repositories, four failure modes appear:

1. **Broken Knowledge Graphs:** Dead `[[WikiLinks]]`, missing `#heading` anchors, broken `.canvas` file nodes, orphans, and invalid YAML frontmatter.
2. **Instruction Bloat (Context Rot):** Oversized `CLAUDE.md` / `AGENTS.md` / `SKILL.md` files wasting context tokens and degrading model reasoning.
3. **Stale Path References:** Instruction files referencing scripts or files that no longer exist in the repository.
4. **AI-Induced Secret Leaks:** Agents accidentally writing server IPs, API keys, `.env` files, or private emails into committed notes.

## Quick Start

Install via Homebrew Tap (macOS / Linux):

```bash
brew install Arielkap/tap/contextguard
```

Or run directly from source without installing external packages:

```bash
python3 -m contextguard check --path /path/to/repo
python3 -m contextguard budget --path /path/to/repo
python3 -m contextguard refs --path /path/to/repo [--fix]
python3 -m contextguard opsec --path /path/to/repo
```

Or initialize `.contextguard.json` and install `pre-commit` + `pre-push` OPSEC hooks:

```bash
python3 -m contextguard init --path /path/to/repo
python3 -m contextguard install-hooks --path /path/to/repo
```

## Subcommands

- `check`: Runs `graph`, `budget`, `refs`, and `opsec` together.
- `graph`: Checks `[[WikiLinks]]`, `#anchors`, Markdown links, embeds, `.canvas` nodes, orphans, and YAML frontmatter.
- `budget`: Estimates token footprint for always-loaded (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`) vs on-demand (`SKILL.md`) instructions and flags stale files.
- `refs`: Verifies that repo-relative paths cited in inline code inside instruction/skill files actually exist on disk.
- `opsec`: Scans directory or `--staged` git diff for secrets, private keys, non-whitelisted IPv4s, emails, and forbidden files.
