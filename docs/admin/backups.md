---
title: Backups
sub: you can trust.
description: Encrypted copies of the database, in a folder or in S3 storage.
---

Everything GateKeeper knows is in one database file. A backup is a copy of it, encrypted with your `SECRET_KEY`.

::: warning Keep your SECRET_KEY
Without the same `SECRET_KEY` a backup cannot be restored. Keep it somewhere other than the server.
:::

## Set it up

Open **System**, then **Backups**.

| Field | Meaning |
|---|---|
| Keep them | Nowhere, in a folder, or in S3 storage |
| Folder | A path inside the container. Mount a folder from the host there. |
| How often | Only when you ask, every hour, every day or every week, counted from the last backup |
| How many to keep | The oldest are deleted |

For a folder, add it to your compose file and enter `/backups`:

```yaml
volumes:
  - /host/path/backups:/backups
```

GateKeeper runs as user `1000`, which needs access to that folder:

```bash
sudo chown -R 1000:1000 /host/path/backups
```

If you set `PUID` and `PGID`, use those numbers instead. See [Install](/getting-started/installation#use-another-user).

S3 works with any compatible store:

| Store | Address | Region | Address style |
|---|---|---|---|
| AWS S3 | `https://s3.amazonaws.com` | The bucket's region | AWS S3, R2 |
| Cloudflare R2 | `https://<account-id>.r2.cloudflarestorage.com` | `auto` | AWS S3, R2 |
| Backblaze B2 | `https://s3.<region>.backblazeb2.com` | The bucket's region | AWS S3, R2 |
| MinIO, Garage | Your own address | Yours | MinIO, Garage |

**Back up now** makes one straight away. Today and System warn you when the last backup failed, when the folder cannot be written to, or when the last backup is more than 7 days old. The Backups page says what is wrong.

## Restore

- From the list: choose **Restore**.
- From a file you downloaded: choose **Restore from a file**. It must come from a GateKeeper with the same `SECRET_KEY`.

Then restart GateKeeper. It swaps in the backup when it starts. Anything newer than the backup is lost, and everyone signs in again.

## How it is encrypted

The copy is encrypted with AES-256-GCM. The key is the SHA-256 hash of your `SECRET_KEY`. Files are named like `gatekeeper-2026-01-15T14-30-00Z.db.enc`.
