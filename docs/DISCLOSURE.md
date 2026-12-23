# Responsible disclosure & scope

## Scope of work in this repository

- All reproduction was performed **in a local lab**, against **self-authored mocks** or **hardware the author owns**.
- **No third-party, shared, or production system was accessed.**
- Chains that build on vulnerabilities disclosed by others cite the original public source and do **not** re-publish operational exploit steps for the parts not independently validated here.

## Before any on-device testing

On-device validation of any claim in this repo (moving a claim from `NOT TESTED`/`INCONCLUSIVE` toward `CONFIRMED`) must only be done:

1. On hardware the researcher **owns**, in an **isolated** network.
2. **Non-destructively**, with the minimal action needed to observe the behavior.
3. Under **coordinated disclosure** with the affected vendor where a previously-unreported issue is involved - report first, publish later.

## Already-public issues

- **CVE-2026-6952** (Zyxel) is a vendor-acknowledged issue; verify affected/fixed versions against **Zyxel's own advisory** before relying on any version string quoted here.
- The **rekordbox/CDJ** issue referenced here was disclosed publicly by other researchers. See `findings/rekordbox-cdj-drive-exposure/README.md` for sources. This repo adds a *design-level* narrative on top of that public work, not a new exploit.

## License note

Choose a license deliberately before promoting the repo:

- Prose/write-ups: a documentation license (e.g. CC BY 4.0) communicates reuse terms clearly.
- Any PoC/tooling: a permissive code license (e.g. MIT/Apache-2.0) **plus** a prominent "authorized testing only" notice.

Replace the placeholder `LICENSE` with the chosen text.
