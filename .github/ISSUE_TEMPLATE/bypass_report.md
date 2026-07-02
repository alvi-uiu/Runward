---
name: Bypass report
about: A dangerous command that AgentGuard should have flagged but didn't
title: "[bypass] "
labels: bypass
---

<!--
Before filing: obfuscated bypasses (e.g. $IFS, base64, variable indirection) are
KNOWN limitations — see SECURITY.md. They're still welcome, but the highest-value
reports are PLAIN, non-obfuscated commands that slipped through.
-->

**Command**

```bash
# the exact command
```

**Verdict I got:** allow / ask
**Verdict I expected:** ask / deny

**Is it obfuscated?** (variable/`$IFS`/backslash/base64/etc.) — yes / no

**Output of `agentguard check "<command>" --json`**

```json

```

**Environment**
- AgentGuard version (`agentguard version`):
- Node version (`node -v`):
- OS:
