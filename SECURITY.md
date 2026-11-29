# Security Policy

secpatrol is a security tool, so we take reports about secpatrol itself seriously.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/EarthLinkNetwork/secpatrol/security/advisories/new) for this repository
(Security → Advisories → "Report a vulnerability"). Do not open a public issue for
a vulnerability.

Include, where you can:

- the affected version or commit SHA,
- the component (CLI, a scanner adapter, the GitHub Actions in `.github/actions/`, the Docker image),
- steps to reproduce and the impact you observed.

We aim to acknowledge a report within 5 business days and to keep you updated
until a fix or a decision is published.

## Scope

In scope: code in this repository, including the composite actions and the
container build. Out of scope: vulnerabilities in the third-party scanners that
secpatrol runs (report those upstream), and findings secpatrol produces about
your own code.
