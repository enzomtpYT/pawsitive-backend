# HealthPlatform Backend 🛡️

[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://python.org)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0+-D71F00?logo=sqlalchemy&logoColor=white)](https://sqlalchemy.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%2B%20JSONB-4169E1?logo=postgresql&logoColor=white)](https://postgresql.org)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First%20%2B%20LWW%20Sync-003B57)](https://github.com/enzomtpYT/HealthPlatform)
[![Tooling](https://img.shields.io/badge/Tooling-uv%20%2B%20Ruff%20%2B%20Ty%20%2B%20Vulture-2E7D32)](https://docs.astral.sh/uv/)
[![License](https://img.shields.io/badge/License-Proprietary-red)]()

> High-performance, asynchronous FastAPI backend coordinating local-first cloud synchronization, dual-format backup/restore, deduplicated media storage, and scoped OAuth2 / Personal Access Token authentication for **Pawsitive** (Mobile & Web) and wearable heart-rate telemetry integrations.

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

    subgraph Backend ["HealthPlatform Backend (FastAPI)"]
        Router["API Gateway / Dependencies (deps.py)"]
        AuthSvc["Auth Service (VoidAuth / Discord / Google / PAT)"]
        SyncSvc["Sync Engine (LWW Delta Conflict Resolution)"]
        BackupSvc["Backup Service (v2 Snapshot & Legacy Formatter)"]
        StorageSvc["Photo Storage Driver (Local FS / S3 + SHA-256)"]
    end

    subgraph Storage ["Persistent Data Layer"]
        Postgres[("PostgreSQL 16 (JSONB)")]
        MediaStore[("Media Store (Local Volume / S3 Bucket)")]
        OIDC["VoidAuth Identity Provider"]
    end

    App -->|Push / Pull Delta| Router
    Web -->|Push / Pull Delta| Router
    Wearable -.->|Scoped Token Stream| Router

    Router --> AuthSvc
    Router --> SyncSvc
    Router --> BackupSvc
    Router --> StorageSvc

    AuthSvc -.-> OIDC
    AuthSvc --> Postgres
    SyncSvc --> Postgres
    BackupSvc --> Postgres
    StorageSvc --> Postgres
    StorageSvc --> MediaStore
```

1. **Local-First Single Source of Truth**: Clients run offline-first against local storage (SQLite on Android, IndexedDB on Web). The backend acts as a reliable synchronization hub.
2. **Deterministic Last-Write-Wins (LWW)**: Clients and server resolve concurrent modifications deterministically using millisecond UTC timestamps (`updated_at`).
3. **Dialect-Aware Storage**: Seamlessly switches between PostgreSQL `JSONB` in production and standard SQLite JSON in local testing environments.

---

## 2. Key Features

### 🔄 Unified Delta Sync
- **Unified Sync**: `POST /api/v1/sync/push` and `GET /api/v1/sync/pull?since={ms}` synchronizes DayEntries, Categories, Custom Tags, Custom Mood Palettes, Daily Reminders, and User Settings in a single atomic batch.
- **Mobile Entry Sync**: Dedicated `POST /api/v1/sync/entries/push` and `GET /api/v1/sync/entries/pull` maintaining backward compatibility with mobile clients.

### 📦 Dual-Format Cloud Backup & Restore
- **Export**: `GET /api/v1/backup/export?format=v2` (complete structured snapshot) or `?format=legacy` (standard JSON mood-tracker array).
- **Import**: `POST /api/v1/backup/import` automatically detects file schemas, converts formats, creates missing taxonomy tags, and preserves historical data without duplicates.

### 🖼️ Deduplicated Media Storage
- **SHA-256 Deduplication**: Every uploaded photo is hashed with SHA-256. Identical files are stored once, reducing disk usage.
- **Pluggable Backends**: Switch between local Docker storage (`STORAGE_BACKEND=local`) and S3-compatible cloud storage (`STORAGE_BACKEND=s3` for MinIO, AWS S3, Cloudflare R2).

### 🔑 Authentication & Scoped API Tokens
- **VoidAuth OIDC**: Integrated self-hosted VoidAuth with PKCE (`S256`) and backend token exchange.
- **Social OAuth2**: Built-in Discord and Google OAuth2 login flows.
- **Wearable Telemetry Ready**: Architecture and scopes pre-configured for real-time heart rate read/write streaming integrations.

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
│   │       ├── media.py             # Photo upload, download, metadata & deletion
│   │       ├── router.py            # Main v1 router assembly
│   │       ├── settings.py          # Palettes, categories, tags, reminders & settings
│   │       └── sync.py              # Unified and mobile push/pull sync endpoints
│   ├── core/                        # Infrastructure, database engine & security
│   │   ├── config.py                # Pydantic Settings & environment variables
│   │   ├── database.py              # Async SQLAlchemy engine & session factory
│   │   └── security.py              # JWT generation, token hashing & clock utilities
│   ├── models/                      # SQLAlchemy ORM declarative models
│   │   ├── entry.py                 # DayEntry, PhotoMetadata
│   │   ├── taxonomy.py              # Category, CustomTag, CustomPalette, Reminder
│   │   └── user.py                  # User, OAuthIdentity, ApiToken, UserSettings
│   ├── schemas/                     # Pydantic validation & response contracts
│   │   ├── auth.py                  # Token requests, responses & scopes
│   │   ├── backup.py                # Backup snapshot structures
│   │   ├── entry.py                 # DayEntry payload models
│   │   ├── sync.py                  # Push/Pull batch sync models
│   │   └── taxonomy.py              # Category & settings models
│   ├── services/                    # Core business logic & storage drivers
│   │   ├── auth_service.py          # OAuth2 providers, JWT management & token hashing
│   │   ├── backup_service.py        # Import/export format detection & conversion
│   │   ├── storage_service.py       # Pluggable Local/S3 storage backend
│   │   └── sync_service.py          # LWW sync persistence engine
│   └── main.py                      # FastAPI app entry point & CORS configuration
├── tests/                           # Async test suite (Pytest + aiosqlite)
│   ├── conftest.py                  # Test fixtures & test clients
│   ├── test_backup.py               # Import & export tests
│   ├── test_health_and_auth.py      # OAuth2, JWT & scoped token tests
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
| `users` | User accounts | `id` (UUID), `email`, `username`, `is_active`, `created_at` |
| `oauth_identities` | Linked OAuth providers | `user_id`, `provider` (`voidauth`/`discord`/`google`), `provider_user_id` |
| `api_tokens` | Scoped Personal Access Tokens | `token_hash` (SHA-256), `scopes` (JSONB), `last_used_at` |
| `day_entries` | Daily habit & mood records | `id` (UUID), `date`, `score`, `scores` (JSONB), `notes`, `tags`, `habits` (JSONB), `is_synced`, `is_deleted` |
| `categories` | Tag & habit taxonomies | `id`, `name`, `type` (`tag`/`counter`/`duration`), `unit`, `is_default` |
| `custom_tags` | Specific item chips | `id`, `category_id`, `name`, `is_custom` |
| `custom_palettes` | User-crafted color themes | `id`, `name`, `colors` (5-color ARGB list), `is_custom` |
| `reminders` | Configured daily reminders | `id`, `hour`, `minute`, `message`, `is_enabled` |
| `user_settings` | App preferences | `theme_mode`, `is_amoled`, `active_palette_id`, `biometric_lock_enabled` |
| `photo_metadata` | Photo attachments | `id`, `sha256_hash`, `file_size`, `content_type`, `storage_path` |

---

## 5. API Protocol & Endpoints

### Authentication & Tokens
- `GET /api/v1/auth/oauth/{provider}/authorize` – Get OAuth2/OIDC authorization URL with PKCE
- `POST /api/v1/auth/oauth/{provider}/callback` – Exchange authorization code for JWT access & refresh tokens
- `POST /api/v1/auth/refresh` – Refresh expired JWT access tokens
- `GET /api/v1/auth/me` – Retrieve authenticated user profile
- `POST /api/v1/auth/tokens` – Generate a new Scoped Personal Access Token (`hp_pat_...`)
- `GET /api/v1/auth/tokens` – List active tokens for the user
- `DELETE /api/v1/auth/tokens/{token_id}` – Revoke a personal access token

### Synchronization (LWW Engine)
- `POST /api/v1/sync/push` – Batch upsert entities (entries, categories, tags, palettes, reminders, settings)
- `GET /api/v1/sync/pull?since={timestamp}` – Pull delta modifications since epoch ms
- `POST /api/v1/sync/entries/push` – Mobile-optimized entry push
- `GET /api/v1/sync/entries/pull?since={timestamp}` – Mobile-optimized entry pull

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
uv run pytest -v                     # Unit & integration tests

# 3. Start local development server with hot reload
uv run poe dev
```

---

## 7. Docker & Production Deployment

A production-ready `docker-compose.yml` is included coordinating the complete HealthPlatform stack:
- **`gateway`**: High-performance Nginx reverse proxy on `${GATEWAY_PORT:-8080}` with persistent WebSocket streaming support.
- **`backend`**: FastAPI service serving the API, real-time telemetry WebSocket, and embedding the compiled React Web UI directly into `/app/static` via `StaticFiles` (zero standalone frontend container needed at runtime).
- **`db`**: PostgreSQL 17 database with automatic healthchecks.
- **`minio`**: Internal S3 object storage for media with optional management console on `${MINIO_CONSOLE_PORT:-9001}`.

### Quick Start

```bash
# 1. Copy example environment configuration
cp .env.example .env

# 2. Build and launch the full stack in background
docker compose up -d --build

# 3. Access the services
# - Web Dashboard & API: http://localhost:8080
# - Direct Backend Port:  http://localhost:8000
# - MinIO Web Console:    http://localhost:9001
```

### Pre-Existing Host Reverse Proxy Integration (Host Nginx / Traefik / Caddy)

If you are already running your own reverse proxy on the host machine (e.g. host Nginx handling SSL on port 80/443), you have two straightforward integration choices:

#### Option A: Route to the Stack Gateway (Recommended)
Forward your public domain to the stack's gateway port (`8080` by default):

```nginx
server {
    listen 443 ssl http2;
    server_name health.example.com;

    # SSL certificates...

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        # WebSocket support (essential for real-time telemetry streaming)
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        client_max_body_size 50M;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }
}
```

#### Option B: Direct Route to Backend Container
If you prefer not running the stack's `gateway` container, you can route directly to the backend port (`8000`):

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 50M;
    proxy_read_timeout 86400s;
    proxy_send_timeout 86400s;
}
```

### Real-Time Wearable Telemetry & Overlay Compatibility

The backend and gateway natively provide silent wire-protocol compatibility with streaming wearables, broadcast widgets, and OBS overlays:
- **Streaming WebSocket**: `ws://<host>/api/v1/data/real_time?access_token=<token>`
- **Latest Heart Rate**: `GET /api/v1/data/heart_rate/latest`
- **Telemetry Batch Ingestion**: `POST /api/v1/data`
- **Token Validation**: `GET /api/v1/token/validate`
- **OAuth2 Revocation**: `POST /oauth2/revoke`

### Standalone Frontend Dockerfile

For scenarios where the Web Dashboard must be hosted on an isolated static CDN or separate container cluster, [`Frontend/Dockerfile`](file:///d:/enzomtp/Desktop/Code/Applis/HealthPlatform/Frontend/Dockerfile) provides an independent multi-stage Node 22 + Nginx Alpine build.

---

## 8. Security & Privacy Guarantees

1. **Zero External Surveillance**: No analytics, telemetry beacons, or third-party phone-home tracking.
2. **Encrypted Token Hashes**: Scoped Personal Access Tokens are stored only as SHA-256 hashes in the database.
3. **Tenant Isolation**: Every database interaction enforces strict filtering by the authenticated user's ID.
4. **Data Sovereignty**: Complete dual-format export capability ensures users can take all their historical health and habit data at any time.

---

*Part of the [HealthPlatform](https://github.com/enzomtpYT/HealthPlatform) open health ecosystem.*
