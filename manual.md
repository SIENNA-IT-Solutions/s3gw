# S3GW — Complete Operator & Developer Manual (How-To Reference)

> **Scope:** Exhaustive feature-by-feature configuration manual for `s3gwGateway.js`. Every parameter documented below corresponds 1:1 to what is implemented and enforced at the Cloudflare Edge.

---

## Table of Contents

1. [Worker Environment & Bindings (`wrangler.toml`)](#1-worker-environment--bindings-wranglertoml)
2. [KV License Anatomy (1 KV Key = 1 Proxied Bucket)](#2-kv-license-anatomy-1-kv-key--1-proxied-bucket)
3. [Multi-Cloud Backend Settings (AWS, R2, Scaleway, OVH, Wasabi, B2, Oracle, IBM, On-Prem)](#3-multi-cloud-backend-settings)
4. [Feature How-To: Inline S3 Firewall & IPS (Allowlists vs Denylists)](#4-feature-how-to-inline-s3-firewall--ips)
5. [Feature How-To: Ransomware Killswitch & Admin Operation Lock](#5-feature-how-to-ransomware-killswitch--admin-operation-lock)
6. [Feature How-To: DLP Volumetric Quotas & Auto-Quarantine](#6-feature-how-to-dlp-volumetric-quotas--auto-quarantine)
7. [Feature How-To: Cloaked Presigned URLs & API Integration (3 Modes)](#7-feature-how-to-cloaked-presigned-urls--api-integration-3-modes)
8. [Feature How-To: Stealth Canary Tripwires & Real-Time SOC Webhooks](#8-feature-how-to-stealth-canary-tripwires--real-time-soc-webhooks)
9. [Feature How-To: AI Agent Telemetry (`X-Agent-ID`, `X-Workflow-ID`, `X-Session-ID`)](#9-feature-how-to-ai-agent-telemetry)
10. [Feature How-To: SIEM Audit Logging in R2 & CORS](#10-feature-how-to-siem-audit-logging-in-r2--cors)
11. [Troubleshooting & HTTP Error Reference](#11-troubleshooting--http-error-reference)

---

## 1. Worker Environment & Bindings (`wrangler.toml`)

S3GW runs as a single Cloudflare Worker connected to **one KV namespace** (bucket policies & optional DLP counters) and **one R2 bucket** (asynchronous JSON SIEM logs).

| Binding / Variable | Required | Accepted Names | Purpose |
|---|---|---|---|
| **KV Namespace** | Yes | `LICENSES_KV` or `LICENSES` | Stores per-bucket JSON licenses (keyed by `gateway.access_key`), single-use token markers (`used_token:*`), DLP counters (`dlp:*`), and quarantines (`quarantine:*`). |
| **R2 Bucket** | Recommended | `R2_GATEWAY` or `S3GW_R2` | Stores async JSON audit logs under `<licenseKey>/YYYY/MM/DD/log<8chars><ts>_<rand>.json` (and `_unauthenticated/...` for unauthenticated probes). |
| `GATEWAY_HOST` | Yes | env var | Your public gateway hostname (e.g. `s3.yourdomain.com`). Used for virtual-host bucket extraction and SIEM log `gateway.host`. |
| `DISABLE_DLP_KV_WRITES` | No (`"false"`) | env var | Set to `"true"` to disable KV writes for DLP counters and single-use tokens (Zero-KV-Write mode). **Does NOT disable IPS allowlists/denylists.** |
| `AUDIT_ONLY_MODE` | No (`"false"`) | env var | Set to `"true"` to bypass allowlists globally while still enforcing denylists, ransomware killswitch, and logging. |
| `CORS_ALLOWED_ORIGINS` | No (`""`) | env var | Comma-separated fallback origins (e.g. `"https://app.yourdomain.com"` or `"*"`). Overridden per bucket by `security_policy.allowed_origins`. |
| `ALERT_WEBHOOK_URL` | No (`""`) | env var | Global fallback SOC webhook URL (Slack, Teams, PagerDuty, ntfy, custom). Overridden per bucket by `security_policy.alerting.webhook_url`. |

---

## 2. KV License Anatomy (1 KV Key = 1 Proxied Bucket)

Each proxied bucket is stored as **one JSON value in `LICENSES_KV`** whose **KV Key MUST match `gateway.access_key`** (8–128 chars matching `[A-Za-z0-9_.\-!#^&*@$%~+=]`).

> **Performance note:** KV reads are cached in a bounded in-memory LRU cache (`60s` positive TTL, `5s` negative TTL, max `1000` entries). Changes in KV propagate within 60 seconds globally.

### Complete Reference Schema (`s3gwLicence.json`)

```json
{
  "activated": true,
  "expires_at": "2099-12-31T23:59:59Z",
  "bucket": "my-production-bucket",
  "disable_dlp_kv_writes": false,
  "gateway": {
    "enabled": true,
    "access_key": "GW_ACME_PROD_01",
    "secret_key": "GENERATE_A_LONG_RANDOM_SECRET_HERE",
    "created_at": "2026-01-01T00:00:00.000Z",
    "cloak_backend_headers": true,
    "presigned_urls": {
      "enabled": true,
      "allow_encrypted_tokens": true,
      "allow_hmac_tokens": true,
      "allow_sigv4_query": true,
      "allow_bearer_minting": true,
      "default_ttl_seconds": 900,
      "max_ttl_seconds": 86400,
      "enforce_single_use": false,
      "allowed_methods": ["GET", "HEAD"]
    }
  },
  "accessKey": "REAL_BACKEND_S3_ACCESS_KEY",
  "secretKey": "REAL_BACKEND_S3_SECRET_KEY",
  "endpoint": "s3.eu-west-3.amazonaws.com",
  "region": "eu-west-3",
  "forceVirtualHost": true,
  "forcePathStyle": false,
  "security_policy": {
    "audit_only_mode": false,
    "allowed_origins": ["https://app.yourdomain.com"],
    "allowed_countries": [],
    "blocked_countries": ["RU", "CN", "KP", "IR", "T1"],
    "allowed_ips": [],
    "blocked_ips": ["185.220.101.0/24"],
    "allowed_asns": [],
    "blocked_asns": [4134, 4837],
    "allowed_user_agents": [],
    "blocked_user_agents": ["sqlmap", "nikto", "nmap"],
    "allowed_extensions": [],
    "blocked_extensions": [".exe", ".sh", ".bat", ".ps1"],
    "allow_admin_operations": false,
    "ransomware_killswitch": true,
    "canary_paths": [
      "finance/2026/payroll_master_confidential.xlsx",
      "secrets/*"
    ],
    "alerting": {
      "webhook_url": "https://your-webhook-endpoint.example.com/s3gw-alerts"
    },
    "dlp_quotas": {
      "enabled": true,
      "max_download_bytes_per_hour": 10737418240,
      "max_get_requests_per_minute": 600,
      "max_delete_requests_per_minute": 60,
      "quarantine_duration_seconds": 3600
    }
  }
}
```

Push / update via Wrangler CLI:
```bash
wrangler kv key put --binding=LICENSES_KV "GW_ACME_PROD_01" --path=s3gwLicence.json
```

### Instant Key Revocation & Expiration
- Set `"activated": false` or `"gateway": { "enabled": false }` in KV (or let `"expires_at"` pass) to immediately revoke a virtual gateway key without touching your real backend IAM credentials. Propagates globally within ≤60s.

---

## 3. Multi-Cloud Backend Settings

Configure `endpoint`, `region`, `forceVirtualHost`, and `forcePathStyle` depending on your backend S3 provider:

| Storage Provider | `endpoint` Example | `region` Example | `forceVirtualHost` | `forcePathStyle` |
|---|---|---|---|---|
| **AWS S3** | `s3.eu-west-3.amazonaws.com` | `eu-west-3` | `true` | `false` |
| **Cloudflare R2** | `<account_id>.r2.cloudflarestorage.com` | `auto` | **`false`** | **`true`** *(required for TLS)* |
| **Scaleway** | `s3.fr-par.scw.cloud` | `fr-par` | `true` | `false` |
| **OVHcloud** | `s3.rbx.io.cloud.ovh.net` | `rbx` | `true` | `false` |
| **Backblaze B2** | `s3.eu-central-003.backblazeb2.com` | `eu-central-003` | `true` | `false` |
| **Wasabi** | `s3.eu-central-2.wasabisys.com` | `eu-central-2` | `true` | `false` |
| **Oracle OCI (S3 Compat)** | `<ns>.compat.objectstorage.eu-paris-1.oraclecloud.com` | `eu-paris-1` | `false` | `true` *(or `true`/`false` if bucket DNS enabled)* |
| **IBM COS** | `s3.eu-de.cloud-object-storage.appdomain.cloud` | `eu-de` | `true` | `false` |
| **MinIO / Ceph / RustFS / Garage (On-Prem)** | `https://minio.internal.example.com` | `us-east-1` | `false` | `true` |

> **Why Cloudflare R2 MUST use Path-Style:** R2's wildcard TLS certificate covers `*.r2.cloudflarestorage.com` (one subdomain level). Requesting `<bucket>.<account_id>.r2.cloudflarestorage.com` causes a TLS handshake failure. S3GW automatically defaults R2 to Path-Style (`forcePathStyle: true`).

### Connecting Your First S3 Client (30-Second Quick-Start)
Point any standard S3 client (`aws-cli`, `boto3`, `rclone`, Cyberduck, Veeam, WinSCP, AWS SDK JS/Go/PHP) to your gateway URL with your **virtual** `gateway.access_key` / `gateway.secret_key`:

```bash
# AWS CLI example (use your real bucket name OR "_" to cloak it)
AWS_ACCESS_KEY_ID=GW_ACME_PROD_01 \
AWS_SECRET_ACCESS_KEY=YOUR_GATEWAY_SECRET_KEY \
aws s3 ls s3://_/ --endpoint-url https://sub.domain.tld
```

- **Path-Style & Virtual-Host client support:** Both `https://sub.domain.tld/<bucket>/<key>` (or `/_/<key>`) and `https://<bucket>.sub.domain.tld/<key>` are accepted automatically based on `GATEWAY_HOST`.
- **Synthetic `ListBuckets` (`GET /`):** Calling `aws s3 ls --endpoint-url https://sub.domain.tld` or connecting via Cyberduck / S3 Browser never queries your backend's `ListBuckets` API — S3GW synthesizes a clean XML response listing **only** the single bucket bound to that key.
- **Modern SDK Streaming (`aws-chunked` & `x-amz-trailer`):** S3GW transparently decodes `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` and `STREAMING-UNSIGNED-PAYLOAD-TRAILER` streams and strips `x-amz-trailer` before re-signing upstream, so `boto3 >= 1.36`, AWS CLI v2.23+, AWS SDK v3, and Veeam work out of the box against every S3 backend (Scaleway, OVH, R2, MinIO, etc.).

---

## 4. Feature How-To: Inline S3 Firewall & IPS

All 5 perimeter dimensions support **both a blocklist (denylist) and an allowlist**, with full functional parity:

| Dimension | Blocklist Key | Allowlist Key | Matching Behavior |
|---|---|---|---|
| **Countries (GeoIP)** | `blocked_countries` | `allowed_countries` | ISO 3166-1 alpha-2 uppercase (`"FR"`, `"CA"`, `"US"`, `"KP"` for North Korea, `"T1"` for Tor). Allowlist is **fail-closed** (`Unknown`/`XX` rejected). |
| **IP / CIDR** | `blocked_ips` | `allowed_ips` | Exact IPv4, IPv4 CIDR (`/0`–`/32`), canonicalized IPv6, IPv6 CIDR (`/0`–`/128`), and IPv4-mapped IPv6 (`::ffff:a.b.c.d`). |
| **Autonomous Systems** | `blocked_asns` | `allowed_asns` | Integer (`4134`) or string (`"AS4134"`). Allowlist is **fail-closed** if ASN is unavailable. |
| **User-Agent** | `blocked_user_agents` | `allowed_user_agents` | Case-insensitive substring match (e.g. `"rclone"`, `"aws-cli"`, `"sqlmap"`). Allowlist rejects empty User-Agent. |
| **File Extensions** | `blocked_extensions` | `allowed_extensions` | Applied on `PUT` / `POST` uploads (`putObject`, `copyObject`, `uploadPart`, multipart). Leading dot optional (`".exe"` or `"exe"`). `blocked_extensions` also catches compound patterns (`file.exe.bak`). |

### How Blocklist + Allowlist Interact
- **Blocklist only (default, recommended for open/distributed teams):** Leave `allowed_*` as `[]` and populate `blocked_*`. Everything passes except denied items.
- **Allowlist mode (strict zero-trust):** Populate `allowed_*` (e.g. `allowed_countries: ["FR", "CA"]`). Only matching traffic is allowed.
- **Combining both (exceptions inside an allowlist):** Denylists are evaluated **first** (deny overrides allow — standard AWS IAM & firewall semantics). This lets you allow a whole corporate range (`allowed_ips: ["198.51.100.0/24"]`) while blocking one compromised host (`blocked_ips: ["198.51.100.42"]`).
- **Audit-Only Mode:** Set `"audit_only_mode": true` inside `security_policy` to temporarily ignore allowlists while keeping denylists and ransomware killswitch active.

### Always-On Built-In Protections (Zero Configuration Needed)
- **Bucket isolation:** A key bound to `"bucket": "prod-data"` can never read or write `"other-bucket"` (`403 UNAUTHORIZED_BUCKET_ACCESS`).
- **Cross-bucket copy block:** Inspects and decodes `x-amz-copy-source`; blocks any copy whose source bucket differs from `license.bucket` (`403 CROSS_BUCKET_COPY_FORBIDDEN`).
- **Recursive path traversal defense:** Decodes up to 5 levels of URI encoding (`%252e%252e`) and blocks `.` / `..` segments (`400 PATH_TRAVERSAL_DETECTED`).
- **SigV4 anti-replay:** Enforces constant-time HMAC comparison and ±15-minute clock skew window (`403 SIGV4_REPLAY_OR_CLOCK_SKEW`).

---

## 5. Feature How-To: Ransomware Killswitch & Admin Operation Lock

### Ransomware Killswitch (`ransomware_killswitch: true`)
- Enabled **by default** (set explicitly to `false` only if you must store encrypted archives with blocked extensions).
- Inspects only the **decoded object basename** (so folder names like `/vault/backup/` never cause false positives) across single `PUT`, `CopyObject`, `POST`, and multipart uploads (`createMultipartUpload`, `uploadPart`, `completeMultipartUpload`).
- Blocks **55+ known ransomware extensions** (`.locked`, `.lockbit`, `.blackcat`, `.akira`, `.qilin`, `.medusa`, `.ryuk`, `.wannacry`, `.encrypted`, etc.) including compound suffixes like `invoice.pdf.lockbit.id882`.
- On trigger: blocks inline with `403`, logs `risk_level: "critical"` + `RANSOMWARE_EXTENSION_DETECTED`, and fires the `s3gw.security.ransomware_killswitch_triggered` SOC webhook immediately.

### Admin Operation Lock (`allow_admin_operations: false`)
- Prevents destructive or posture-weakening bucket control-plane calls **even if the real backend S3 credentials have admin IAM permissions**.
- Blocked operations (25 total): `deleteBucket`, `putBucketVersioning`, `putBucketLifecycle`, `deleteBucketLifecycle`, `putObjectLockConfiguration`, `putBucketReplication`, `deleteBucketReplication`, `putBucketPolicy`, `deleteBucketPolicy`, `putBucketAcl`, `putBucketCors`, `deleteBucketCors`, `putBucketWebsite`, `deleteBucketWebsite`, `putBucketEncryption`, `deleteBucketEncryption`, `putBucketLogging`, `putBucketNotification`, `putPublicAccessBlock`, `deletePublicAccessBlock`, `putOwnershipControls`, `deleteOwnershipControls`, `putBucketTagging`, `deleteBucketTagging`.

---

## 6. Feature How-To: DLP Volumetric Quotas & Auto-Quarantine

Configure inside `security_policy.dlp_quotas`:

```json
"dlp_quotas": {
  "enabled": true,
  "max_download_bytes_per_hour": 10737418240,
  "max_get_requests_per_minute": 600,
  "max_delete_requests_per_minute": 60,
  "quarantine_duration_seconds": 3600
}
```

- **`max_download_bytes_per_hour`**: Caps hourly egress (bytes). Example: `10737418240` = 10 GiB/h.
- **`max_get_requests_per_minute`**: Stops scraping / enumeration bursts (`GET` & `listObjects`).
- **`max_delete_requests_per_minute`**: Anti-wiper limit. **Batch-aware**: on `POST ?delete` (`deleteObjects`), S3GW parses the XML payload to count the exact number of `<Object>` entries (`N`) and blocks immediately if `N` exceeds the quota *before* forwarding to the backend!
- **Auto-Quarantine**: Breaching any quota quarantines both the virtual access key (`quarantine:<key>`) and source IP (`quarantine:<key>:<ip>`) immediately in the isolate cache (`0ms`) + KV for `quarantine_duration_seconds`, returns `429 SlowDown`, and fires the `s3gw.security.dlp_quarantine_triggered` webhook.
- **Unblocking early:** Delete `quarantine:<key>` and `quarantine:<key>:<ip>` from `LICENSES_KV` (expires automatically otherwise).
- **Zero-KV-Write Mode:** Set `"dlp_quotas": { "enabled": false }` or `"disable_dlp_kv_writes": true` to disable KV writes while keeping all IPS firewall rules and R2 logging 100% active.

---

## 7. Feature How-To: Cloaked Presigned URLs & API Integration (3 Modes)

S3GW can be integrated into **any existing presigned URL workflow** under your own `https://sub.domain.tld` — with **3 complementary modes** depending on your stack and security level.

### KV Configuration (`gateway.presigned_urls`)

```json
"gateway": {
  "cloak_backend_headers": true,
  "presigned_urls": {
    "enabled": true,
    "allow_encrypted_tokens": true,
    "allow_hmac_tokens": true,
    "allow_sigv4_query": true,
    "allow_bearer_minting": true,
    "default_ttl_seconds": 900,
    "max_ttl_seconds": 86400,
    "enforce_single_use": false,
    "allowed_methods": ["GET", "HEAD"]
  }
}
```

| Parameter | Default | Description |
|---|---|---|
| `enabled` | `true` | Master switch for all presigned URL modes (cloaked tokens + SigV4 query). |
| `allow_encrypted_tokens` | `true` | Enables `v1e.` AES-256-GCM encrypted tokens (object path & metadata 100% hidden). |
| `allow_hmac_tokens` | `true` | Enables `v1.` HMAC-SHA256 stateless tokens (can be generated offline in 0ms). |
| `allow_sigv4_query` | `true` | Enables standard `?X-Amz-Algorithm=AWS4-HMAC-SHA256...` presigned URLs from AWS SDK / `boto3` / `aws s3 presign`. |
| `allow_bearer_minting` | `true` | Allows calling `POST /_s3gw/presign` with `Authorization: Bearer <access_key>:<secret_key>` (set `false` to require AWS SigV4 even for minting). |
| `default_ttl_seconds` | `900` | Default expiration (15 min) when `expires_in` is omitted. |
| `max_ttl_seconds` | `86400` | Hard maximum TTL ceiling (24h) enforced across all 3 modes. |
| `enforce_single_use` | `false` | Forces every cloaked link to be single-use even if the caller doesn't pass `single_use: true`. |
| `allowed_methods` | `["GET","HEAD"]` | Add `"PUT"` to allow cloaked/presigned uploads directly from browsers or partners. |
| `cloak_backend_headers` | `true` | Strips `Server`, `x-powered-by`, `via`, `x-amz-*`, `x-scw-*`, `x-ovh-*`, `x-rgw-*`, `x-b2-*`, `x-cos-*`, `x-oss-*` from responses. |

---

### Mode 1 — REST API (`POST https://sub.domain.tld/_s3gw/presign`) · Maximum Cloaking (`v1e` AES-256-GCM)

Call S3GW directly as a REST API from any backend (Node, Python, PHP, Go, n8n, Ansible, curl).

**Request:**
```bash
curl -s -X POST https://sub.domain.tld/_s3gw/presign \
  -H "Authorization: Bearer GW_ACME_PROD_01:YOUR_GATEWAY_SECRET_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "key": "invoices/2026/inv-994812.pdf",
    "method": "GET",
    "expires_in": 900,
    "mode": "encrypted",
    "short_prefix": "dl",
    "single_use": true,
    "ip_bind": "203.0.113.0/24",
    "filename": "invoice-994812.pdf",
    "content_type": "application/pdf",
    "correlation_id": "order-994812"
  }'
```

**Supported JSON Body Fields:**
- `key` *(required; aliases: `object_key`, `path`)*: Object key inside the bucket (leading bucket name automatically stripped if included).
- `method` *(optional, default `"GET"`)*: `"GET"`, `"HEAD"`, or `"PUT"` (must be allowed in `allowed_methods`).
- `expires_in` *(optional; alias: `ttl`)*: Validity in seconds, clamped to `[1, max_ttl_seconds]`.
- `mode` *(optional, default `"encrypted"`)*: `"encrypted"` (`v1e.` AES-256-GCM) or `"hmac"` (`v1.` HMAC-SHA256).
- `short_prefix` *(optional, default `"dl"`)*: `"dl"` → `/dl/<token>` or `"s"` → `/s/<token>`.
- `single_use` *(optional, default `false`)*: Burns the link after the first `200`/`206`/`304` response (`HEAD` does not consume it). Requires KV writes enabled (`disable_dlp_kv_writes: false`) so `used_token:<jti>` can be recorded.
- `ip_bind` *(optional)*: Exact IPv4/IPv6 or CIDR (e.g. `"203.0.113.42"` or `"203.0.113.0/24"`).
- `filename` *(optional)*: Sets `Content-Disposition: attachment; filename="<filename>"` (or pass raw `disposition` / `content_disposition`).
- `content_type` *(optional)*: Overrides response `Content-Type`.
- `correlation_id` *(optional, max 128 chars)*: Recorded in R2 SIEM logs under `correlation.correlation_id` for both minting and download events.

**Response (`200 OK`):**
```json
{
  "url": "https://sub.domain.tld/dl/v1e.R1dfQUNNRV9QUk9EXzAx.XGY6l8AA...",
  "token": "v1e.R1dfQUNNRV9QUk9EXzAx.XGY6l8AA...",
  "mode": "encrypted",
  "method": "GET",
  "expires_in": 900,
  "expires_at": "2026-11-28T19:30:00.000Z",
  "single_use": true,
  "ip_bind": "203.0.113.0/24",
  "jti": "a7120e9545c28dc6",
  "correlation_id": "order-994812"
}
```

---

### Mode 2 — Offline 0ms Stateless Minting (`v1.` HMAC-SHA256)

Generate `https://sub.domain.tld/dl/v1.<ak_b64>.<payload_b64>.<sig_b64>` **locally inside your app with zero HTTP call** to the gateway.

- **Key derivation:** `HMAC-SHA256(key="S3GW_CLOAK_HMAC_V1", data=gateway.secret_key)`
- **Payload claims:** `{"k": "path/to/file.pdf", "m": "GET", "iat": 1795800000, "exp": 1795800900, "jti": "hex16", "su": 1, "ip": "203.0.113.0/24", "cd": "attachment; filename=\"file.pdf\"", "ct": "application/pdf", "cid": "order-123"}` (`su`, `ip`, `cd`, `ct`, `cid` optional).
- **Signature:** `base64url(HMAC-SHA256(derived_key, "v1." + ak_b64 + "." + payload_b64))`

*(See Python reference implementation in `README.md`, Step 3C.)*

---

### Mode 3 — Zero-Code Drop-In Standard AWS SigV4 Presigned URLs (`?X-Amz-Signature=...`)

If you already generate presigned URLs using `boto3`, AWS SDK JS/PHP/Go, or `aws s3 presign`, **keep your exact existing code** — just point `endpoint_url` to `https://sub.domain.tld` with your virtual `gateway.access_key` / `gateway.secret_key`!

```python
import boto3
from botocore.config import Config

s3 = boto3.client(
    "s3",
    endpoint_url="https://sub.domain.tld",
    aws_access_key_id="GW_ACME_PROD_01",
    aws_secret_access_key="YOUR_GATEWAY_SECRET_KEY",
    region_name="eu-west-3",
    config=Config(s3={"addressing_style": "path"}),
)

# Pass Bucket="_" to cloak the real backend bucket name in the public URL!
url = s3.generate_presigned_url(
    "get_object",
    Params={"Bucket": "_", "Key": "invoices/2026/inv-994812.pdf"},
    ExpiresIn=900,
)
# -> https://sub.domain.tld/_/invoices/2026/inv-994812.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&...
```

> **Pro tip (`Bucket="_"`):** Passing `_` as the bucket name tells S3GW to transparently map the request to `license.bucket` on the backend while hiding your real bucket name from the URL! Response headers are also fully cloaked (`fullCloak: true`).

---

## 8. Feature How-To: Stealth Canary Tripwires & Real-Time SOC Webhooks

### Canary Tripwires (`security_policy.canary_paths`)
Place decoy filenames or folder wildcards in `canary_paths` (or alias `canary_objects`):
```json
"canary_paths": [
  "finance/2026/payroll_master_confidential.xlsx",
  "backups/db_root_credentials.sql",
  "secrets/*"
]
```
- Monitored operations: `GET` (`getObject`), `DELETE` (`deleteObject`), and batch `POST ?delete` (`deleteObjects` — parses every `<Key>` in the XML batch!).
- Behavior: Request passes through **stealthily** (the attacker receives no tip-off), logs to R2 with `security.risk_level: "critical"`, `security.canary_hit: true`, `flags: [..., "canary_tripped"]`, and immediately sends a SOC webhook alert.

### Webhook Alerting (`security_policy.alerting.webhook_url`)
- Resolution order: `license.security_policy.alerting.webhook_url` → `license.alert_webhook_url` → `env.ALERT_WEBHOOK_URL`.
- Sends `POST` JSON containing both structured `details` and human-readable `text` / `content` fields (directly compatible with Slack, Discord, Teams, PagerDuty, ntfy, n8n, or any SIEM webhook).
- **3 Critical Events Fired:**
  1. `s3gw.security.canary_tripped`
  2. `s3gw.security.ransomware_killswitch_triggered`
  3. `s3gw.security.dlp_quarantine_triggered`

---

## 9. Feature How-To: AI Agent Telemetry

Attach up to 3 optional, non-blocking HTTP headers to any S3 request (or presign mint call):
- `X-Agent-ID` (e.g. `rag-analyst-01`)
- `X-Workflow-ID` (e.g. `wf-quarterly-audit`)
- `X-Session-ID` (e.g. `sess-9f3a2c`)

S3GW records them inside every R2 SIEM log under `ai_context` and includes them inside every SOC webhook alert (`details.ai_agent_id`, `ai_workflow_id`, `ai_session_id`). All `listObjects` `prefix` and `delimiter` query parameters are also logged under `operation.prefix` / `operation.delimiter` so you can see exactly which folders an agent explored.

---

## 10. Feature How-To: SIEM Audit Logging in R2 & CORS

- **Log Path Convention:** `<licenseKey>/YYYY/MM/DD/log<first8chars><unixMs>_<6hex>.json`
- **Unauthenticated Probes:** Logged under `_unauthenticated/YYYY/MM/DD/...` (useful for threat hunting; ignored by per-client DAM views).
- **Logged Methods:** `GET`, `HEAD`, `PUT`, `DELETE`, and `POST` actions (`createMultipartUpload`, `completeMultipartUpload`, `deleteObjects`, `restoreObject`, `createPresignedUrl`), plus **100% of blocked requests** and **100% of canary hits**.
- **CORS (`security_policy.allowed_origins`):** Leave `[]` to preserve your backend bucket's native CORS headers, or set an array of allowed origins (e.g. `["https://app.yourdomain.com"]`) for browser direct downloads/uploads and preflight `OPTIONS` handling.

---

## 11. Troubleshooting & HTTP Error Reference

S3GW intentionally returns **generic AWS-compatible XML errors** to external callers (to prevent fingerprinting) while recording the exact `security.block_reason` inside your private R2 SIEM logs:

| HTTP Status | Public XML `<Code>` | Internal `block_reason` in R2 Logs | Cause & Fix |
|---|---|---|---|
| `400` | `InvalidURI` | `PATH_TRAVERSAL_DETECTED` | Path contained `.` or `..` (even URL-encoded). |
| `403` | `AccessDenied` | `MISSING_AWS_SIGV4_AUTH` | Request had neither SigV4 header nor SigV4 presigned query. |
| `403` | `InvalidAccessKeyId` | `UNKNOWN_LICENSE_KEY` / `ACCESS_KEY_MISMATCH` | KV key not found or does not match `gateway.access_key`. |
| `403` | `SignatureDoesNotMatch` | `INVALID_AWS_SIGNATURE` | Wrong `gateway.secret_key` or proxy altered signed headers. |
| `403` | `RequestTimeTooSkewed` | `SIGV4_REPLAY_OR_CLOCK_SKEW` | Client clock off by >15 min or expired presigned TTL. |
| `403` | `AccessDenied` | `UNAUTHORIZED_BUCKET_ACCESS` | Requested bucket does not match `license.bucket` (use `license.bucket` or `_`). |
| `403` | `AccessDenied` | `CROSS_BUCKET_COPY_FORBIDDEN` | `x-amz-copy-source` referenced another bucket. |
| `403` | `AccessDenied` | `GEO_RESTRICTED` / `IP_NOT_ALLOWED` / `ASN_BLOCKED` / `USER_AGENT_DENYLIST` | Blocked by `security_policy` IPS rule. |
| `403` | `AccessDenied` | `ADMIN_OPERATION_FORBIDDEN_BY_GATEWAY_POLICY` | `allow_admin_operations: false` blocked a bucket admin call. |
| `403` | `AccessDenied` | `RANSOMWARE_EXTENSION_DETECTED` | Upload filename matched a ransomware or blocked extension. |
| `403` | `AccessDenied` | `PRESIGNED_URL_EXPIRED` / `SINGLE_USE_TOKEN_ALREADY_CONSUMED` / `TOKEN_IP_MISMATCH` | Cloaked or presigned link expired, already consumed, or used from wrong IP. |
| `429` | `SlowDown` | `QUARANTINED_BY_QUOTA` / `QUOTA_*_EXCEEDED` | DLP volumetric quota exceeded; key quarantined for `quarantine_duration_seconds`. |
