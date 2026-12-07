# Security Policy

## Reporting a Vulnerability

If you discover a security issue (for example, path-traversal bypass, symlink escape, or OPSEC regex false-negative), please do **not** open a public issue with exploit payloads before triage.

Contact via [armako.co.uk](https://armako.co.uk/) or GitHub Private Vulnerability Reporting.

## Design Guarantees

- Zero third-party runtime dependencies (Python `3.10+` standard library only).
- Does not follow symlinks or resolve file references outside the configured repository root.
- Never transmits repository contents over the network.
