# Security policy

## Supported versions

Only the newest release receives fixes. Pin an exact version (see
[tags and updating](docs/operations.md#image-and-tags)) and update when a
release is announced.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use
[Report a vulnerability](https://github.com/nicostav/rampart/security/advisories/new)
on the repository's Security tab to send a private report, and include:

- the version or image tag and how you run it,
- what you did, what you expected and what happened,
- a sample config only if it is needed to reproduce (remove real addresses and secrets first).

Expect an acknowledgement within a few days. Fixes ship as a new image tag;
the changelog names the issue once a fix is available.

## What is in scope

- authentication, sessions, tenant and role separation (a user reading or changing another tenant's data)
- the upload and parsing path (crashes, resource exhaustion or file access from a crafted config)
- secrets from uploaded configs showing up in the UI, the API or `data.json`
- the container image and its dependencies

## What is not

- running Rampart over plain HTTP on an untrusted network (it speaks HTTP; put TLS in front, see [docs/operations.md](docs/operations.md))
- a system admin or tenant admin doing what their role allows
- findings in the review itself: Rampart is a heuristic aid, not a compliance certification, and a missed or false finding is a normal bug, not a vulnerability

## Handling of uploaded data

Uploaded configs are stored unencrypted in the `/data` volume and are never
served back as files. Secret values (pre-shared keys, passwords, SNMP
communities, private keys) are redacted in the parsed output, but the raw upload
still contains them: protect the volume and its backups like the configs themselves. Backup archives
(`FW_BACKUP_DIR`) contain the database, including password hashes, and every raw
upload, unencrypted: give the backup location the same access control as `/data`
and keep it off the disk the data lives on.
