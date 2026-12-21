# Pawsitive Backend 🛡️

[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://python.org)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0+-D71F00?logo=sqlalchemy&logoColor=white)](https://sqlalchemy.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17%20%2B%20JSONB-4169E1?logo=postgresql&logoColor=white)](https://postgresql.org)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First%20%2B%20LWW%20Sync-003B57)](https://github.com/enzomtpYT/pawsitive)
[![Tooling](https://img.shields.io/badge/Tooling-uv%20%2B%20Ruff%20%2B%20Ty%20%2B%20Vulture-2E7D32)](https://docs.astral.sh/uv/)
[![License](https://img.shields.io/badge/License-Proprietary-red)]()

> High-performance, asynchronous FastAPI backend coordinating local-first cloud synchronization, Zero-Knowledge End-to-End Encryption (E2EE) key slot management, dual-format backup/restore, deduplicated media storage, and scoped OAuth2 / Personal Access Token authentication for **Pawsitive** (Mobile & Web) and wearable heart-rate telemetry integrations.

> [!WARNING]
> **AI-Generated ("Vibecoded") Software:** This project has been heavily vibecoded with AI assistance. It has **not** undergone a formal security audit and may contain bugs, architectural flaws, or security vulnerabilities. Use at your own risk and review the code before relying on it in production or with sensitive data.

---

## Table of Contents

- [1. Architecture & Synchronization Engine](#1-architecture--synchronization-engine)
- [2. Key Features](#2-key-features)
- [3. Project Structure & Clean Layers](#3-project-structure--clean-layers)
- [4. Data Schema & Persistence](#4-data-schema--persistence)
- [5. API Protocol & Endpoints](#5-api-protocol--endpoints)
- [6. Development & Quality Tooling](#6-development--quality-tooling)
- [7. Docker & Production Deployment](#7-docker--production-deployment)
- [8. Security & Privacy Guarantees](#8-security--privacy-guarantees)

---

## 1. Architecture & Synchronization Engine

```mermaid
graph TD
    subgraph Clients ["Local-First Clients"]
        App["Pawsitive Android App (SQLite)"]
        Web["Pawsitive Web Client (IndexedDB)"]
        Wearable["Wearable Heart Rate Stream"]
    end

    subgraph Backend ["Pawsitive Backend (FastAPI)"]
        Router["API Gateway / Dependencies (deps.py)"]
        AuthSvc["Auth Service (VoidAuth / Discord / Google / PAT)"]
        SyncSvc["Sync Engine (LWW Delta Conflict Resolution)"]
        BackupSvc["Backup Service (v2 Snapshot & Legacy Formatter)"]
        StorageSvc["Photo Storage Driver (Local FS / S3 + SHA-256)"]
        E2EESvc["E2EE Slot Service (Zero-Knowledge DEK Escrow)"]
        HRSvc["Heart Rate Service (Timeseries & Real-Time Stream)"]
    end

    subgraph Storage ["Persistent Data Layer"]
        Postgres[("PostgreSQL 17 (JSONB)")]
        MediaStore[("Media Store (Local Volume / S3 Bucket)")]
        OIDC["VoidAuth Identity Provider"]
    end

    App -->|"Push / Pull Delta"| Router
    Web -->|"Push / Pull Delta"| Router
    Wearable -.->|"Scoped Token Stream"| Router

    Router --> AuthSvc
    Router --> SyncSvc
    Router --> BackupSvc
    Router --> StorageSvc
    Router --> E2EESvc
    Router --> HRSvc

    AuthSvc -.-> OIDC
    AuthSvc --> Postgres
    SyncSvc --> Postgres
    BackupSvc --> Postgres
    StorageSvc --> Postgres
    StorageSvc --> MediaStore
    E2EESvc --> Postgres
    HRSvc --> Postgres
```

1. **Local-First Single Source of Truth**: Clients run offline-first against local storage (SQLite on Android, IndexedDB on Web). The backend acts as a reliable synchronization hub.
2. **Deterministic Last-Write-Wins (LWW)**: Clients and server resolve concurrent modifications deterministically using millisecond UTC timestamps (`updated_at`).
3. **Zero-Knowledge Key Slots**: Server stores opaque wrapped keys and ciphertext without ever having access to the user's plaintext password, passphrase, or journal entries.
4. **Dialect-Aware Storage**: Seamlessly switches between PostgreSQL `JSONB` in production and standard SQLite JSON in local testing environments.

---

## 2. Key Features

### 🔄 Unified Delta Sync
- **Unified Sync**: `POST /api/v1/sync/push` and `GET /api/v1/sync/pull?since={ms}` synchronizes DayEntries, Categories, Custom Tags, Custom Mood Palettes, Daily Reminders, and User Settings in a single atomic batch.
- **Mobile Entry Sync**: Dedicated `POST /api/v1/sync/entries/push` and `GET /api/v1/sync/entries/pull` maintaining backward compatibility with mobile clients.

### 🔐 Zero-Knowledge End-to-End Encryption (E2EE) Slots
- **Key Wrapping Slots**: `GET /api/v1/e2ee/slots`, `PUT /api/v1/e2ee/slots`, and `DELETE /api/v1/e2ee/slots/{slot_id}` manage passphrase recovery keys (`phrase`) and enrolled device keys (`device:<uuid>`).
- **Overwrite Safety**: Attempting to overwrite an existing passphrase slot without `force_reset=true` returns `409 Conflict`, preventing accidental loss of historical encryption keys.

### 📦 Dual-Format Cloud Backup & Restore
- **Export**: `GET /api/v1/backup/export?format=v2` (complete structured snapshot) or `?format=legacy` (standard JSON mood-tracker array).
- **Import**: `POST /api/v1/backup/import` automatically detects file schemas, converts formats, creates missing taxonomy tags, and preserves historical data without duplicates.

### 🖼️ Deduplicated Media Storage
- **SHA-256 Deduplication**: Every uploaded photo is hashed with SHA-256. Identical files are stored once, reducing disk usage.
- **Pluggable Backends**: Switch between local Docker storage (`STORAGE_BACKEND=local`) and S3-compatible cloud storage (`STORAGE_BACKEND=s3` for MinIO, AWS S3, Cloudflare R2).

### 🔑 Authentication & Scoped API Tokens (`paw_pat_...`)
- **VoidAuth OIDC**: Integrated self-hosted VoidAuth with PKCE (`S256`) and backend token exchange.
- **Social OAuth2**: Built-in Discord and Google OAuth2 login flows.
- **Scoped Personal Access Tokens**: Tokens begin with `paw_pat_` with 12-char random prefix and SHA-256 database hashing.
- **5 Intent-Based Scopes**:
  - `telemetry:write`: Ingest live wearable heart rate & sensor data (Smartwatches, Gadgetbridge, BLE daemons). Zero diary access.
  - `telemetry:read`: Read live & historical heart rate data (Watchfaces, external dashboards).
  - `diary:read`: Read-only access to entries, mood tags, photos, and E2EE key slots.
  - `diary:sync`: Full two-way sync for entries, photos, taxonomy, settings, and E2EE key slots (Mobile and companion apps).
  - `backup:export`: Export complete encrypted account backup archives (Automated NAS/cron scripts).
  - `*`: Full administrative account access (including creating/revoking tokens).
- **OAuth2 Telemetry Authorization Server**:
  - Implicit Grant (`GET/POST /oauth2/authorize`, default 1-year TTL via `OAUTH2_IMPLICIT_TOKEN_TTL_SECONDS`, `scope` echoed in redirect fragment, `response_mode=web_page` manual token copy view with CSP-strict `/oauth2/assets/oauth-ui.js`).
  - Authorization Code Grant with PKCE (`S256`/`plain`) and refresh token rotation (`POST /oauth2/token`).
  - RFC 8628 Device Authorization Flow (`POST /oauth2/device_authorization`, `GET/POST /oauth2/device`, `grant_type=urn:ietf:params:oauth:grant-type:device_code`).
  - Pre-accept HTTP `401`/`400` WebSocket handshake denials (`7005`/`7006`/`6003`/`6009`) and `POST /oauth2/revoke`.
- **Backwards Compatibility**: Transparent `SCOPE_ALIASES` mapping ensures legacy granular tokens (`sync:read`, `sync:write`, `heart_rate:read`, `heart_rate:write`, `backup:all`, etc.) continue functioning without modification.

---

## 3. Project Structure & Clean Layers

```
Backend/
├── alembic/                         # Versioned SQLAlchemy/Alembic migrations (001..009)
├── src/
│   ├── api/                         # HTTP controllers & dependency injection
│   │   ├── deps.py                  # AuthContext, Bearer, HttpOnly Cookie & Scoped Token guards
│   │   └── v1/                      # Versioned routers
│   │       ├── auth.py              # OAuth2/OIDC, JWT/cookie sessions, providers, GDPR & PAT CRUD
│   │       ├── backup.py            # Streaming dual-format import & export
│   │       ├── e2ee.py              # Zero-knowledge key slot escrow & conflict resolution
│   │       ├── heart_rate.py        # Real-time WS v1/v2, batch telemetry, HRV & broadcast widgets
│   │       ├── media.py             # Deduplicated photo & encrypted audio upload/download
│   │       ├── router.py            # Main v1 router assembly
│   │       ├── settings.py          # Palettes, categories, tags, smart reminders & settings
│   │       └── sync.py              # Unified and mobile push/pull sync endpoints
│   ├── core/                        # Infrastructure, database engine & security
│   │   ├── config.py                # Pydantic Settings & environment variables
│   │   ├── database.py              # Async SQLAlchemy engine & startup column migrations
│   │   ├── logging.py               # Structured JSON logging & security audit logger
│   │   └── security.py              # JWT generation, token hashing & clock utilities
│   ├── models/                      # SQLAlchemy ORM declarative models
│   │   ├── e2ee.py                  # E2eeSlotModel
│   │   ├── entry.py                 # DayEntryModel, EntryPhotoModel, EntryAudioModel
│   │   ├── heart_rate.py            # HeartRateSampleModel, DailyRollup, Widgets, PairCodes
│   │   ├── taxonomy.py              # CategoryModel, CustomTagModel, CustomPaletteModel, ReminderModel
│   │   └── user.py                  # User, OAuthIdentity, ApiToken, RefreshToken, UserSettings
│   ├── schemas/                     # Pydantic validation & response contracts
│   │   ├── auth.py                  # Token, session, provider & scope contracts
│   │   ├── backup.py                # Backup V2 snapshot structures
│   │   ├── e2ee.py                  # Slot requests, responses & conflict models
│   │   ├── entry.py                 # DayEntry, Photo & Audio payload models
│   │   ├── heart_rate.py            # Heart rate/HRV stream frames, batch & widget schemas
│   │   ├── sync.py                  # Push/Pull batch sync models
│   │   └── taxonomy.py              # Category goals, smart reminders & settings models
│   ├── services/                    # Core business logic & storage drivers
│   │   ├── auth_service.py          # OAuth2/OIDC providers, JWT/cookie sessions, GDPR & PATs
│   │   ├── backup_service.py        # Streaming import/export format detection & conversion
│   │   ├── e2ee_service.py          # Slot management & overwrite conflict resolution
│   │   ├── heart_rate_service.py    # Time-series/HRV ingestion, rollups & async WS fanout
│   │   ├── janitor_service.py       # Background pruning for expired tokens & >90d orphans
│   │   ├── rate_limit_service.py    # DB-backed sliding-window rate limiter
│   │   ├── storage_service.py       # Pluggable Local/S3 photo & audio storage backends
│   │   └── sync_service.py          # Clock-skew clamped LWW sync persistence engine
│   └── main.py                      # FastAPI app entry point, security headers, static SPA & CORS
├── tests/                           # Async test suite (Pytest + aiosqlite, 52 test cases)
│   ├── conftest.py                  # Test fixtures & test clients
│   ├── test_backup.py               # Import & export tests
│   ├── test_e2ee.py                 # Key slots, conflict handling & recovery tests
│   ├── test_health_and_auth.py      # OAuth2, JWT & scoped token tests
│   ├── test_heart_rate.py           # Heart rate stream & telemetry tests
│   ├── test_media.py                # Photo deduplication & S3 driver tests
│   ├── test_security_hardening.py   # Sprint 1 security hardening regression suite
│   ├── test_sprint2_operational.py  # Sprint 2 operational maturity, rollups & OBS v2 suite
│   ├── test_sprint4_v130.py         # Sprint 4 v1.3.0 HRV/audio & Wave 4 smart reminders suite
│   └── test_sync.py                 # LWW conflict resolution tests
├── pyproject.toml                   # Project dependencies & quality tool settings
└── README.md                        # Documentation
```

---

## 4. Data Schema & Persistence

### Core Relational Models

| Table | Description | Key Attributes |
| :--- | :--- | :--- |
| `users` | User accounts | `id` (UUID), `email`, `username`, `is_active`, `token_valid_after`, `created_at` |
| `oauth_identities` | Linked OAuth providers | `user_id`, `provider` (`voidauth`/`discord`/`google`), `provider_user_id` |
| `api_tokens` | Scoped Personal Access Tokens | `token_hash` (SHA-256), `scopes` (JSONB), `last_used_at` |
| `refresh_tokens` | Scoped session refresh tokens | `jti`, `user_id`, `scopes` (JSONB), `client_id`, `token_class`, `expires_at` |
| `e2ee_slots` | Zero-knowledge key slots | `user_id`, `slot` (`phrase`/`state`/`device:<uuid>`), `wrap_type`, `wrapped_dek`, `salt`, `iterations` |
| `day_entries` | Daily habit & mood records | `id`, `date`, `score`, `scores`, `score_timestamps`, `notes`, `tags`, `habits`, `images`, `audio_notes`, `health_metrics`, `is_encrypted`, `payload`, `is_deleted` |
| `heart_rate_samples` | Biometric telemetry | `id`, `user_id`, `bpm`, `rr_intervals_ms`, `hrv_rmssd`, `battery_percent`, `measured_at` |
| `heart_rate_daily_rollups` | Incremental daily HR/HRV stats | `user_id`, `day`, `min_bpm`, `max_bpm`, `avg_bpm`, `sample_count`, `avg_hrv_rmssd` |
| `telemetry_widgets` | OBS/broadcast overlay configs | `id`, `user_id`, `name`, `style_config`, `share_token` |
| `categories` | Tag & habit taxonomies | `id`, `name`, `type` (`tags`/`counter`/`duration`), `unit`, `goal_value`, `goal_period` |
| `custom_tags` | Specific item chips | `id`, `category_id`, `name` |
| `custom_palettes` | User-crafted color themes | `id`, `name`, `colors` (5-color ARGB list), `is_custom` |
| `reminders` | Smart daily/weekday reminders | `id`, `hour`, `minute`, `message`, `is_enabled`, `days` (`1..7`), `skip_if_logged` |
| `user_settings` | App preferences | `theme_mode`, `is_amoled`, `active_palette_id`, `biometric_lock_enabled`, `extra_prefs` |
| `entry_photos` | Deduplicated photo attachments | `id`, `entry_id`, `sha256`, `size_bytes`, `mime_type`, `storage_key` |
| `entry_audio` | Deduplicated voice memo attachments | `id`, `entry_id`, `sha256`, `size_bytes`, `duration_ms`, `mime_type`, `storage_key` |

---

## 5. API Protocol & Endpoints

### System & Health Contract
- `GET /health` – DB-aware system health and protocol versioning handshake (returns HTTP `503` when DB is unavailable):
  ```json
  {
    "service": "Pawsitive Backend",
    "status": "healthy",
    "database": "connected",
    "version": "1.3.0",
    "protocol_version": 1,
    "min_client_version": "1.0.0",
    "storage_backend": "local",
    "features": ["oauth2_discord_google", "oauth2_authorization_server", "scoped_api_tokens", "entry_sync", "unified_state_sync", "cloud_backup_v2_and_legacy", "media_storage_deduplicated", "lww_conflict_resolution", "heart_rate_scope_ready", "telemetry_batch_ingest", "telemetry_intraday_buckets", "telemetry_websocket_v2", "broadcast_widgets", "broadcast_widgets_v2", "hrv_biometrics", "encrypted_audio_memos"]
  }
  ```

### Authentication, Sessions & Account Lifecycle
- `GET /api/v1/auth/oauth/{provider}/authorize` – Get OAuth2/OIDC authorization URL with signed Login CSRF `state` & PKCE
- `POST /api/v1/auth/oauth/{provider}/callback` – Exchange authorization code for JWT access/refresh tokens + `HttpOnly; SameSite=Lax` web cookies
- `POST /api/v1/auth/refresh` – Rotate single-use refresh token (JSON body or `HttpOnly` cookie)
- `POST /api/v1/auth/logout` – Revoke refresh token and clear `HttpOnly` session cookies
- `GET /api/v1/auth/sessions` – List active refresh-token sessions
- `POST /api/v1/auth/sessions/revoke-all` – Revoke all sessions and bump `users.token_valid_after`
- `GET /api/v1/auth/providers` & `DELETE /api/v1/auth/providers/{provider}` – Manage linked OAuth providers (prevents unlinking last provider)
- `GET /api/v1/auth/me` & `DELETE /api/v1/auth/me?confirm=true` – Profile & GDPR cascading account + media deletion
- `POST /api/v1/auth/tokens`, `GET /api/v1/auth/tokens`, `POST /api/v1/auth/tokens/{token_id}/refresh`, `DELETE /api/v1/auth/tokens/{token_id}` – Scoped Personal Access Token (`paw_pat_...`) lifecycle
- `GET /api/v1/token/validate` – Fast validation of access tokens and scopes

### Zero-Knowledge E2EE Slots
- `GET /api/v1/e2ee/slots` – Fetch active wrapped key slots for the user
- `PUT /api/v1/e2ee/slots` – Register or update wrapped DEK slots (overwriting `phrase` or disabling `state` requires `force_reset=true` + interactive JWT)
- `DELETE /api/v1/e2ee/slots/{slot}` – Revoke device slots (deleting `phrase`/`state` requires `force_reset=true` + interactive JWT)

### Synchronization & Settings (LWW Engine)
- `POST /api/v1/sync/push` – Batch upsert entities (clock-skew clamped LWW, explicit `rejected_entry_ids` when vault rejects plaintext, additive `v1.3.0` entry/category/smart-reminder fields)
- `GET /api/v1/sync/pull?since={timestamp}&cursor=&limit=` – Delta pull with optional cursor pagination (`next_cursor`, `has_more`)
- `POST /api/v1/sync/entries/push` & `GET /api/v1/sync/entries/pull?since={timestamp}` – Mobile-optimized entry sync
- `GET|PUT /api/v1/settings`, `GET|POST /api/v1/settings/{palettes|categories|tags|reminders}` – Manage appearance preferences, category goals (`goal_value`/`goal_period`), and smart reminders (`days` ISO `1..7`, `skip_if_logged`)

### Biometrics, Telemetry, Watch Pairing & Broadcast Widgets
- `WS /api/v1/data/real_time` & `WS /api/v2/data/real_time` – Live biometrics WebSocket streams (decoupled background fanout; WS v2 `heartRate` frames include `hrv_rmssd`)
- `POST /api/v1/data` & `POST /api/v1/data/batch` – Single and batch (up to 500 samples) wearable ingestion accepting optional `rr_intervals_ms` (250–2500 ms) & `hrv_rmssd` (1–300) with incremental `heart_rate_daily_rollups` (`avg_hrv_rmssd`)
- `GET /api/v1/data/heart_rate/latest`, `GET /api/v1/data/battery_level/latest` – Latest telemetry readings
- `GET /api/v1/data/heart_rate?from=&to=&bucket=1m|5m|1h` – Intraday bucketed heart rate queries
- `GET /api/v1/statistics` & `GET /api/v1/statistics/daily?days=` – Aggregated window & daily rollup statistics (including `avg_hrv_rmssd`)
- `POST /api/v1/watch/pair/init`, `POST /api/v1/watch/pair/poll`, `POST /api/v1/watch/pair/approve` – DB-backed RFC 8628 `device_secret` Wear OS pairing
- `GET|POST /api/v1/widgets`, `PUT|POST|DELETE /api/v1/widgets/{widget_id}`, `POST /api/v1/widgets/{widget_id}/rotate-token`, `GET /api/v1/widgets/public/{widget_id}?token=` – Broadcast overlays with revocable share tokens

### Backup & Media
- `GET /api/v1/backup/export?format={v2|legacy}` – Streaming JSON backup export (V2 includes `e2ee_slots`, `telemetry_widgets`, `audio` metadata, category goals, and smart reminder schedules)
- `POST /api/v1/backup/import` & `POST /api/v1/backup/import/file` – Stream-capped JSON backup import
- `POST /api/v1/media/photos`, `GET /api/v1/media/photos?cursor=&limit=`, `GET /api/v1/media/photos/{photo_id}`, `DELETE /api/v1/media/photos/{photo_id}` – Magic-byte validated, EXIF-stripped (and `PAW1` E2EE compatible), SHA-256 deduplicated photo storage
- `POST /api/v1/media/audio`, `GET /api/v1/media/audio?cursor=&limit=`, `GET /api/v1/media/audio/{audio_id}`, `DELETE /api/v1/media/audio/{audio_id}` – Magic-byte validated (WebM/Ogg/M4A/WAV + `PAW1` E2EE blobs, 15 MB cap), SHA-256 deduplicated voice memo storage

### Database Migrations (Alembic)
```bash
uv run alembic upgrade head
```
Alembic migrations (`alembic/` + `alembic.ini`) are bundled into the Docker runtime image.

### Observability & Maintenance
- Structured single-line JSON logging (`src/core/logging.py`) with `X-Request-ID` correlation and security audit events (`pawsitive.audit`).
- PostgreSQL/SQLite-backed sliding-window rate limiting (`rate_limit_events`), pairing codes (`watch_pair_codes`), and ingestion pauses (`ingestion_pauses`) with zero Redis dependency.
- Lightweight background asyncio janitor (`src/services/janitor_service.py`) pruning expired refresh tokens, stale rate-limit windows, >90-day tombstones, and orphaned media blobs.

---

## 6. Development & Quality Tooling

The backend enforces strict code quality and type-safety through Astral's [`uv`](https://docs.astral.sh/uv/) and Poe the Poet:

```bash
# 1. Install dependencies into isolated virtual environment
uv sync

# 2. Run the full verification suite (lint, format, types, deadcode, tests)
uv run poe check

# Or execute individual tools:
uv run ruff check src tests          # Linter (with RUF and T20 print bans)
uv run ruff format --check src tests # Code formatter
uv run ty check src tests            # Static typechecker
uv run vulture src tests             # Dead code analysis
uv run pytest -v                     # Unit & integration tests (52 tests)

# 3. Start local development server with hot reload
uv run poe dev
```

---

## 7. Docker & Production Deployment

A production-ready `docker-compose.yml` is included coordinating the complete Pawsitive stack:
- **`gateway`**: High-performance Nginx reverse proxy on `${GATEWAY_PORT:-8080}` with persistent WebSocket streaming support.
- **`backend`**: FastAPI service serving the API, real-time telemetry WebSocket, and embedding the compiled React Web UI directly into `/app/static` via `StaticFiles` (zero standalone frontend container needed at runtime).
- **`db`**: PostgreSQL 17 database with automatic healthchecks.
- **`minio`**: Internal S3 object storage for media with optional management console on `${MINIO_CONSOLE_PORT:-9001}`.

### Quick Start

```bash
docker compose up -d --build
```

---

## 8. Security & Privacy Guarantees

1. **Zero Third-Party Telemetry**: No phone-home beacons or tracking SDKs.
2. **Zero-Knowledge Encryption**: Plaintext data is never visible to backend services when E2EE is enabled.
3. **Cryptographic Tokens**: Personal Access Tokens are stored strictly as SHA-256 hashes with granular scope validation.
4. **Tenant Isolation**: Every database query strictly filters on the authenticated user's ID.
