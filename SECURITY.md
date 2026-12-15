# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories at
https://github.com/xmonader/gatekeeper/security/advisories/new.
Do not open a public issue for a security problem.

Include:

- The version or commit you tested.
- The storage backend in use (memstore, sqlitestore, or pgstore).
- A minimal reproduction: the policy, the input, and the call that produces the wrong decision.
- The impact: what an attacker can read, change, or bypass.

Fixes land on the `main` branch. There are no tagged releases yet, so
the fix is available from the next commit on `main`.
