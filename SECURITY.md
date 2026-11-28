# Security & responsible use

ScopeHound is a reconnaissance tool for **authorized** security testing: assessing systems you own
or have explicit, written permission to test.

- Every scan requires a recorded authorization (a `# authorization:` line in the scope file, or
  `--authorized-by`). Scans refuse to run without it.
- Every network action is checked against the scope and written to an append-only audit log.
- ScopeHound does **not** send exploit payloads, attempt logins, or try to gain access. It observes
  what is reachable and how it is configured.

Unauthorized scanning may be illegal in your jurisdiction. You are responsible for staying within
the law and your authorization.

To report a vulnerability in ScopeHound itself, open a GitHub issue marked security, or use the
contact in the repository profile.
