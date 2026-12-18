# Security policy

## Reporting a vulnerability
Please report privately; do not open a public issue. Use GitHub's private vulnerability reporting on the repository, or the security contact the maintainer publishes on the project page. (No dedicated security mailbox is configured in this release: set one before you publish.)

Include affected version, reproduction steps and impact. Expect an acknowledgement within a reasonable time; this is a volunteer project with no SLA.

## Process
1. Report received and confirmed privately.
2. Fix prepared and tested.
3. Release plus advisory (see `docs/security-advisories.md`), crediting the reporter if they wish.
4. Please allow time for a fix before public disclosure; 90 days is the suggested maximum.

## Scope
Cryptography, authentication, sync, extension isolation, and the server API. Out of scope: attacks needing prior malware on the user's device, and self-hosted misconfiguration such as serving over plain HTTP.

## Status
Vybrium has not been independently audited. Treat it as pre-production.
