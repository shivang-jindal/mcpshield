# Security policy

## What mcpshield does with your data

mcpshield is a static analyzer. It reads MCP config files as text and never
executes a server, installs a package, fetches a URL or sends telemetry. It
does not read environment variables other than `NO_COLOR` (to decide whether
to colorize output).

Secrets found in configs are masked in findings, and JSON output contains env
and header key names only - never their values.

## Supported versions

The latest `0.x` release on npm receives fixes.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). Please include a reproducer config and
the output you expected. Do not open a public issue for a vulnerability.

The interesting attack surface is the parser: a config is untrusted input, so
crashes, hangs or path traversal from a crafted JSON/JSONC file are in scope.
