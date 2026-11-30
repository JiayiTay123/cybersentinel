# Security Policy

## Supported versions

CyberSentinel is pre-release software. Only the latest commit on `main`
receives fixes.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
private vulnerability reporting ("Report a vulnerability" under the
repository's **Security** tab) and include:

- a description of the issue and its impact,
- steps or a minimal input file to reproduce it,
- the commit or version affected.

You can expect an acknowledgement within seven days.

## Scope

CyberSentinel processes untrusted alert data. Issues such as crashes or
resource exhaustion from crafted input, injection into generated reports, or
leakage of secrets are in scope. The design assumptions and known limitations
are documented in [docs/threat-model.md](docs/threat-model.md).
