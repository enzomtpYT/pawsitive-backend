# Pawsitive Backend 🛡️

[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://python.org)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0+-D71F00?logo=sqlalchemy&logoColor=white)](https://sqlalchemy.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17%20%2B%20JSONB-4169E1?logo=postgresql&logoColor=white)](https://postgresql.org)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First%20%2B%20LWW%20Sync-003B57)](https://github.com/enzomtpYT/pawsitive)
[![Tooling](https://img.shields.io/badge/Tooling-uv%20%2B%20Ruff%20%2B%20Ty%20%2B%20Vulture-2E7D32)](https://docs.astral.sh/uv/)
[![License](https://img.shields.io/badge/License-Proprietary-red)]()

> High-performance, asynchronous FastAPI backend coordinating local-first cloud synchronization, Zero-Knowledge End-to-End Encryption (E2EE) key slot management, dual-format backup/restore, deduplicated media storage, and scoped OAuth2 / Personal Access Token authentication for **Pawsitive** (Mobile & Web) and wearable heart-rate telemetry integrations.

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
- **Backwards Compatibility**: Transparent `SCOPE_ALIASES` mapping ensures legacy granular tokens (`sync:read`, `sync:write`, `heart_rate:read`, `heart_rate:write`, `backup:all`, etc.) continue functioning without modification.

---

## 3. Project Structure & Clean Layers

```
Backend/
├── src/
│   ├── api/                         # HTTP controllers & dependency injection
│   │   ├── deps.py                  # AuthContext, Bearer & Scoped Token guards
│   │   └── v1/                      # Versioned routers
│   │       ├── auth.py              # Login, OAuth callback, JWT refresh, PAT CRUD
│   │       ├── backup.py            # Dual-format import & export
│   │       ├── e2ee.py              # Zero-knowledge key slot escrow & conflict resolution
│   │       ├── heart_rate.py        # Real-time WebSocket stream & batch telemetry
│   │       ├── media.py             # Photo upload, download, metadata & deletion
│   │       ├── router.py            # Main v1 router assembly
│   │       ├── settings.py          # Palettes, categories, tags, reminders & settings
│   │       └── sync.py              # Unified and mobile push/pull sync endpoints
│   ├── core/                        # Infrastructure, database engine & security
│   │   ├── config.py                # Pydantic Settings & environment variables
│   │   ├── database.py              # Async SQLAlchemy engine & session factory
│   │   └── security.py              # JWT generation, token hashing & clock utilities
│   ├── models/                      # SQLAlchemy ORM declarative models
│   │   ├── e2ee.py                  # E2EESlot
│   │   ├── entry.py                 # DayEntry, PhotoMetadata
│   │   ├── heart_rate.py            # HeartRateSample
│   │   ├── taxonomy.py              # Category, CustomTag, CustomPalette, Reminder
│   │   └── user.py                  # User, OAuthIdentity, ApiToken, UserSettings
│   ├── schemas/                     # Pydantic validation & response contracts
│   │   ├── auth.py                  # Token requests, responses & scopes
│   │   ├── backup.py                # Backup snapshot structures
│   │   ├── e2ee.py                  # Slot requests, responses & conflict models
│   │   ├── entry.py                 # DayEntry payload models
│   │   ├── heart_rate.py            # Heart rate stream frames & batch schemas
│   │   ├── sync.py                  # Push/Pull batch sync models
│   │   └── taxonomy.py              # Category & settings models
│   ├── services/                    # Core business logic & storage drivers
│   │   ├── auth_service.py          # OAuth2 providers, JWT management & token hashing
│   │   ├── backup_service.py        # Import/export format detection & conversion
│   │   ├── e2ee_service.py          # Slot management & overwrite conflict resolution
│   │   ├── heart_rate_service.py    # Time-series ingestion & WebSocket broadcast
│   │   ├── storage_service.py       # Pluggable Local/S3 storage backend
│   │   └── sync_service.py          # LWW sync persistence engine
│   └── main.py                      # FastAPI app entry point, static Web SPA mount & CORS
├── tests/                           # Async test suite (Pytest + aiosqlite, 20 test cases)
│   ├── conftest.py                  # Test fixtures & test clients
│   ├── test_backup.py               # Import & export tests
│   ├── test_e2ee.py                 # Key slots, conflict handling & recovery tests
│   ├── test_health_and_auth.py      # OAuth2, JWT & scoped token tests
│   ├── test_heart_rate.py           # Heart rate stream & telemetry tests
│   ├── test_media.py                # Photo deduplication & S3 driver tests
│   └── test_sync.py                 # LWW conflict resolution tests
├── pyproject.toml                   # Project dependencies & quality tool settings
└── README.md                        # Documentation
```

---

## 4. Data Schema & Persistence

### Core Relational Models

| Table | Description | Key Attributes |
| :--- | :--- | :--- |
| `users` | User accounts | `id` (UUID), `email`, `username`, `is_active`, `is_e2ee_enabled`, `created_at` |
| `oauth_identities` | Linked OAuth providers | `user_id`, `provider` (`voidauth`/`discord`/`google`), `provider_user_id` |
| `api_tokens` | Scoped Personal Access Tokens | `token_hash` (SHA-256), `scopes` (JSONB), `last_used_at` |
| `e2ee_slots` | Zero-knowledge key slots | `id` (UUID), `user_id`, `slot_type` (`phrase`/`device`), `wrapped_dek`, `salt`, `iterations`, `device_id` |
| `day_entries` | Daily habit & mood records | `id` (UUID), `date`, `score`, `scores` (JSONB), `notes`, `tags`, `habits` (JSONB), `is_synced`, `is_deleted` |
| `heart_rate_samples` | Biometric telemetry | `id`, `user_id`, `heart_rate`, `rr_intervals_ms`, `steps`, `spo2`, `battery`, `measured_at` |
| `categories` | Tag & habit taxonomies | `id`, `name`, `type` (`tag`/`counter`/`duration`), `unit`, `is_default` |
| `custom_tags` | Specific item chips | `id`, `category_id`, `name`, `is_custom` |
| `custom_palettes` | User-crafted color themes | `id`, `name`, `colors` (5-color ARGB list), `is_custom` |
| `reminders` | Configured daily reminders | `id`, `hour`, `minute`, `message`, `is_enabled` |
| `user_settings` | App preferences | `theme_mode`, `is_amoled`, `active_palette_id`, `biometric_lock_enabled` |
| `photo_metadata` | Photo attachments | `id`, `sha256_hash`, `file_size`, `content_type`, `storage_path` |

---

## 5. API Protocol & Endpoints

### System & Health Contract
- `GET /health` – System health and protocol versioning handshake:
  ```json
  {
    "service": "Pawsitive Backend",
    "status": "healthy",
    "database": "connected",
    "version": "1.0.0",
    "protocol_version": 1,
    "min_client_version": "1.0.0",
    "storage_backend": "local",
    "features": ["oauth2_discord_google", "scoped_api_tokens", "entry_sync", "unified_state_sync", "cloud_backup_v2_and_legacy", "media_storage_deduplicated", "lww_conflict_resolution", "heart_rate_scope_ready"]
  }
  ```

### Authentication & Tokens
- `GET /api/v1/auth/oauth/{provider}/authorize` – Get OAuth2/OIDC authorization URL with PKCE
- `POST /api/v1/auth/oauth/{provider}/callback` – Exchange authorization code for JWT access & refresh tokens
- `POST /api/v1/auth/refresh` – Refresh expired JWT access tokens
- `GET /api/v1/auth/me` – Retrieve authenticated user profile
- `POST /api/v1/auth/tokens` – Generate a new Scoped Personal Access Token (`paw_pat_...`)
- `GET /api/v1/auth/tokens` – List active tokens for the user
- `DELETE /api/v1/auth/tokens/{token_id}` – Revoke a personal access token
- `GET /api/v1/token/validate` – Fast validation of access tokens and scopes

### Zero-Knowledge E2EE Slots
- `GET /api/v1/e2ee/slots` – Fetch active wrapped key slots for the user
- `PUT /api/v1/e2ee/slots` – Register or update a wrapped DEK slot (returns `409 Conflict` on phrase collision unless `force_reset=true`)
- `DELETE /api/v1/e2ee/slots/{slot_id}` – Revoke an enrolled device slot

### Synchronization (LWW Engine)
- `POST /api/v1/sync/push` – Batch upsert entities (entries, categories, tags, palettes, reminders, settings)
- `GET /api/v1/sync/pull?since={timestamp}` – Pull delta modifications since epoch ms
- `POST /api/v1/sync/entries/push` – Mobile-optimized entry push
- `GET /api/v1/sync/entries/pull?since={timestamp}` – Mobile-optimized entry pull

### Biometrics & Telemetry
- `WS /api/v1/data/real_time?access_token={token}` – Continuous biometrics WebSocket stream
- `POST /api/v1/data` – Ingest batch wearable biometric samples
- `GET /api/v1/data/heart_rate/latest` – Retrieve latest heart rate and biometric reading

### Backup & Media
- `GET /api/v1/backup/export?format={v2|legacy}` – Download complete cloud backup snapshot
- `POST /api/v1/backup/import` – Import JSON backup payload
- `POST /api/v1/backup/import/file` – Upload and restore `.json` backup file
- `POST /api/v1/media/upload` – Upload and deduplicate photo attachment
- `GET /api/v1/media/{photo_id}/download` – Stream stored photo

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
uv run pytest -v                     # Unit & integration tests (20 tests)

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
