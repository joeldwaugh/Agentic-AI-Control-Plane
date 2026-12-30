# Adopter bootstrap

This directory holds the local Docker Compose quick-start profile.

- Copy `.env.example` to `.env` and leave secrets empty until they are supplied out of band.
- Leave `THREAD_PROFILE` unset or set it to `production` unless you are in an explicit `dev`, `test`, or `legacy` profile. The default maximum delegation depth is 8.
- `docker compose -f bootstrap/docker-compose.yml up` starts OPA, an optional OCSF/CKG fixture file server, and a proofing validate smoke command.
- Containers bind to loopback. Egress is deny-by-default. Do not add a public route without an SC6 allowlist review.
- `proofing init` scaffolds a workspace. `proofing discover` emits `status: candidate` Tool Cards from offline exports only.

See the testbed [README](../README.md).
