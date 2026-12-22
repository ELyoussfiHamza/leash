# Security Policy

## Reporting a Vulnerability

LEASH is a security-critical zero-trust proxy for autonomous AI agents. If you discover a security vulnerability (for example: an `Origin`/DNS-rebinding bypass, secret redaction evasion, prompt-injection firewall bypass, or HITL fail-open edge case), please report it responsibly:

- Open a GitHub Security Advisory on `https://github.com/ELyoussfiHamza/leash/security/advisories/new`
- Please **do not** disclose exploitable security bypasses in public issues before a fix is available.

## Fail-Closed Design Guarantees

- Binds strictly to `127.0.0.1:4242` by default.
- Enforces `Origin` and `Host` header validation on `/mcp` and `/ws/telemetry` (`403 Forbidden`).
- All HITL approval waits fail-closed (`Deny`) on timeout or channel closure.
- Exported HTML replays automatically run the outbound secret redactor and escape `</script>` sequences before serialization.
