# Encryption at rest

Status, 2026-12-09: **not implemented by AISOP itself.** It is a deployment control, provided by the disk or volume that holds the database and the backups. This page records where AISOP data is stored, what is and is not encrypted today, and what a SOC deployment must configure.

## 1. Where AISOP data is stored (local demo, verified 2026-12-09)

| Data | Location | Encrypted by AISOP? |
|---|---|---|
| PostgreSQL data (evidence, cases, audit, embeddings) | Docker volume `aisop_postgres_data`, which Docker Desktop keeps inside `D:\DockerDesktopWSL\disk\docker_data.vhdx` | No |
| Database backups (`pg_dump -Fc`) | `D:\AISOP-Backups\...` (SHA-256 recorded next to each) | No |
| Application log | `logs/aisop.log` (sensitive keys redacted) | No |
| Ollama models (no evidence) | `D:\AISOP-External\ollama-models` | Not needed |
| API keys | Stored only as SHA-256 hashes in the database | Hashed, not reversible |

In transit, traffic to the workbench and API is TLS (nginx on 127.0.0.1:8443), and every port is bound to loopback.

**Disk encryption on the demo laptop:** unverified. The OS is Windows 11 Home, which has no BitLocker management for data drives. It offers "Device encryption" only on supported hardware. Checking needs an administrator terminal: `manage-bde -status D:`. AISOP makes no claim that the demo disk is encrypted.

## 2. Why AISOP does not encrypt columns itself

- The gate, correlation and claim verification must read evidence in clear text. Column encryption with keys held by the same application would add complexity without protecting against the application or host, which is the realistic threat.
- Hashing (SHA-256) already protects integrity. Encryption at rest protects confidentiality against a stolen disk or backup, and is best done below the database, where it covers data files, WAL, temporary files and backups uniformly.

## 3. What a SOC deployment must configure

| Control | How |
|---|---|
| Full-disk or volume encryption for the database host | Linux: LUKS on the PostgreSQL data volume. Windows Server or Pro: BitLocker on the data drive. Cloud VM: provider-managed disk encryption with company-held keys |
| Encrypted backups | Pipe `pg_dump -Fc` into an encryption tool with a company-held key (for example `age` or GPG, or a 7-Zip AES-256 archive), keep the SHA-256 of the plaintext dump for integrity, store off-host |
| Key custody | Keys held by the company's key management or security team, not on the AISOP host in clear |
| Transport | Internal CA certificate on the reverse proxy (`deploy/nginx/nginx.conf`, see `docs/11_Deployment/TLS_Reverse_Proxy_Guide.md`) |
| Retention and erasure | ADR-023 (documented retention and manual erasure procedure) |

## 4. Demo-laptop checklist (owner, optional)

1. Open an administrator terminal and run `manage-bde -status D:`.
2. If the drive is not protected and the hardware supports it, enable Settings → Privacy & security → Device encryption. Windows 11 Home may only cover the system drive.
3. Do not move the Docker disk without stopping Docker Desktop first.

## 5. Honest statement for the panel

> "AISOP does not encrypt data itself. Encryption at rest is a deployment control on the disk that holds the database and the backups: LUKS or BitLocker on a SOC server, and encrypted off-host backups with company-held keys. On my demo laptop it is not verified, and I don't claim it."
