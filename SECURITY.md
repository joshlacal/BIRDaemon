# Security Policy (`BIRDaemon`)

Security fixes target the latest `main` revision of `BIRDaemon`; older revisions are not maintained separately.

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for an unpatched vulnerability.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/BIRDaemon/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** (or `joshlacal@gmail.com` with `"BIRDaemon security report"` in the subject) including the commit SHA, affected protocol invariant (`I1`–`I16`), impact, and minimal reproduction steps. Do not include live credentials in the initial report.

## Scope & Coordinated Disclosure

Reports involving OpenMLS `0.10.0-rc.1` (`0x0010` `ML-KEM-768+X25519`), Partridge (`blue.catbird.partridge.*`) / `catbird-mls` protocols, `SQLCipher` local state, `nest` device-signed read authority, or `Petrel` authentication may require coordinated fixes across shared Catbird repositories prior to public disclosure.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), at your option.
