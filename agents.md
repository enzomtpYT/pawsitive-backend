# Pawsitive Backend (`Backend`) – Strict AI Agent Guidelines & Architecture Rules

> **CRITICAL DIRECTIVE FOR ALL AI AGENTS (Gemini, Claude, Copilot, Cursor, etc.)**:
> This document defines the mandatory architectural invariants, security rules, privacy constraints, and coding standards for the `Backend/` directory. **You must strictly obey every instruction in this file without exception.**

---

## 1. Project Identity & Architecture Mandate

- **Project Name**: **Pawsitive Backend** (`pawsitive-backend`).
- **Core Role**: Asynchronous, local-first cloud synchronization, Zero-Knowledge End-to-End Encryption (E2EE) key slot management, dual-format backup/restore, photo media deduplication, and OAuth2/OIDC/API token server for **Pawsitive** and wearable heart-rate integrations.
- **Python Standard**: Strictly **Python 3.12+** using modern type syntax (`X | Y` union operators, `list[T]`, `dict[K, V]`, `type` aliases).
- **Submodule Coordination**: `Backend/` is an independent Git submodule wired to `https://github.com/enzomtpYT/pawsitive-backend`. Commit changes inside `Backend/` first with Conventional Commits before updating the parent monorepo pointer.

---

## 2. Security, Privacy & Zero-Telemetry Mandate

Under NO circumstances may an AI agent introduce or suggest any of the following:

1. **NO Third-Party Telemetry**: Strictly forbid Sentry, Datadog, Google Analytics, Firebase, or external telemetry phone-home trackers.
2. **NO Hardcoded Credentials or Production Bypasses**:
   - Never commit API secrets, client secrets, passwords, or encryption keys in git-tracked files.
   - All secrets must load from environment variables via `src.core.config.Settings`.
   - Mock OAuth code exchanges (`mock_code_*`) are strictly forbidden in production (`settings.environment == "production"`).
3. **Scope-Enforced Authorization**:
   - Every protected API route must enforce scopes via `Depends(require_scope("..."))`.
   - Personal Access Tokens (`paw_pat_...`) must be cryptographically hashed (SHA-256) before storing in the database.
   - **5 Primary Intent-Based Scopes**:
     - `telemetry:write`: Wearable biometric ingestion (`/api/v1/data`). Cannot access diary or E2EE slots.
     - `telemetry:read`: Wearable biometric queries (`/api/v1/data/heart_rate/latest`, WebSocket stream).
     - `diary:read`: Read-only access to entries, tags, photos, and E2EE key slots.
     - `diary:sync`: Full sync for entries, taxonomy, photos, settings, and E2EE key slots.
     - `backup:export`: Export encrypted account backups (`/api/v1/backup/export`).
     - `*`: Full administrative account access (including creating/revoking tokens).
   - **Backwards Compatibility**: Transparent `SCOPE_ALIASES` in `src/api/deps.py` maps legacy granular scopes to endpoints so existing tokens continue to function.
4. **Data Isolation**:
   - Every database query in services must filter strictly by authenticated `user_id`. Never allow cross-tenant data leakage.

---

## 3. Local-First, Synchronization & E2EE Invariants

The backend serves as a deterministic cloud replica for local-first clients (Android mobile app, Web dashboard):

### Persistence Rules
- **Primary Keys**: Every syncable entity (`day_entries`, `categories`, `custom_tags`, `custom_palettes`, `reminders`, `e2ee_slots`) utilizes client-generated **UUIDv4** strings. Never assign auto-incrementing integer IDs to syncable models.
- **Timestamps**:
  - Timestamps are strictly stored as **integer milliseconds in UTC** (`int` / `BigInteger`).
  - Every syncable entity must maintain `created_at` and `updated_at`.
- **Soft Deletion (`is_deleted`)**:
  - When clients or users delete items, records must not be immediately purged; set `is_deleted = True` and bump `updated_at` so deletion propagates cleanly to other synchronized devices.
- **Last-Write-Wins (LWW) Conflict Resolution**:
  - In `POST /api/v1/sync/push` and `POST /api/v1/sync/entries/push`, compare incoming `item.updated_at` against existing `record.updated_at`.
  - Only update the database record if `incoming.updated_at >= existing.updated_at`.
- **Zero-Knowledge E2EE Key Slots**:
  - Store opaque wrapped DEK blobs in `e2ee_slots`. The server never possesses user passphrases or unencrypted DEKs.
  - Attempting to overwrite an existing passphrase slot without `force_reset=true` returns `409 Conflict`.
- **Protocol Versioning & Client Compatibility Invariant**:
  - `GET /health` must return `version` (SemVer), integer `protocol_version`, and `min_client_version`.
  - Bumping `protocol_version` or `min_client_version` is reserved for breaking changes to ensure older mobile and web clients show upgrade prompts instead of corrupting sync state.
- **Dialect-Aware Storage**:
  - Use `JSONVariant = JSON().with_variant(JSONB(), "postgresql")` in `src.core.database` to ensure native high-performance binary `JSONB` in PostgreSQL (production) while transparently supporting standard JSON in SQLite (local dev & testing).

---

## 4. Directory Structure & Clean Layer Boundaries

The backend strictly follows a layered architectural pattern:

```
Backend/
├── src/
│   ├── api/                         # FastAPI route controllers & dependencies
│   │   ├── deps.py                  # AuthContext, Bearer extraction, require_scope
│   │   └── v1/                      # Versioned API routes
│   │       ├── auth.py              # Login, OAuth callback, JWT refresh, PAT CRUD
│   │       ├── backup.py            # Dual-format import & export
│   │       ├── e2ee.py              # E2EE key slot management & conflict resolution
│   │       ├── heart_rate.py        # Real-time WebSocket stream & batch biometrics
│   │       ├── media.py             # Photo upload, download, metadata & deletion
│   │       ├── router.py            # Main v1 router assembly
│   │       ├── settings.py          # Palettes, categories, tags, reminders & settings
│   │       └── sync.py              # Unified and mobile push/pull sync endpoints
│   ├── core/                        # Central configuration, DB engine & crypto primitives
│   │   ├── config.py                # Pydantic Settings (.env loader)
│   │   ├── database.py              # Async SQLAlchemy engine, session maker, Base
│   │   └── security.py              # JWT generation/decoding, token hashing, now_ms
│   ├── models/                      # SQLAlchemy DeclarativeBase ORM entities
│   │   ├── e2ee.py                  # E2EESlot
│   │   ├── entry.py                 # DayEntry, PhotoMetadata
│   │   ├── heart_rate.py            # HeartRateSample
│   │   ├── taxonomy.py              # Category, CustomTag, CustomPalette, Reminder
│   │   └── user.py                  # User, OAuthIdentity, ApiToken, UserSettings
│   ├── schemas/                     # Pydantic v2 validation and serialization schemas
│   │   ├── auth.py                  # Token schemas, OAuth URLs, PAT requests
│   │   ├── backup.py                # v2 snapshot & legacy backup schemas
│   │   ├── e2ee.py                  # Slot requests, responses & conflict models
│   │   ├── entry.py                 # DayEntry & Photo schemas
│   │   ├── heart_rate.py            # Heart rate stream frames & batch schemas
│   │   ├── sync.py                  # Unified sync push/pull request & response payloads
│   │   └── taxonomy.py              # Categories, tags, palettes, settings schemas
│   ├── services/                    # Business logic & external storage drivers
│   │   ├── auth_service.py          # OAuth2 providers, JWT lifecycle, PAT handling
│   │   ├── backup_service.py        # Import/export format conversion & normalization
│   │   ├── e2ee_service.py          # E2EE slot escrow & conflict resolution
│   │   ├── heart_rate_service.py    # Time-series ingestion & WebSocket broadcast
│   │   ├── storage_service.py       # Pluggable Local/S3 storage backend with SHA-256 deduplication
│   │   └── sync_service.py          # LWW batch persistence & delta query engine
│   └── main.py                      # FastAPI application factory, static SPA mount, CORS
├── tests/                           # Async pytest integration test suite (20 tests)
│   ├── conftest.py                  # Isolated SQLite test engine fixture & clients
│   ├── test_backup.py               # Dual-format import/export test cases
│   ├── test_e2ee.py                 # Key slots, conflict handling & recovery tests
│   ├── test_health_and_auth.py      # OAuth2, PAT scopes, JWT test cases
│   ├── test_heart_rate.py           # Heart rate stream & telemetry tests
│   ├── test_media.py                # Photo deduplication & S3 driver test cases
│   └── test_sync.py                 # LWW conflict resolution & unified sync test cases
├── pyproject.toml                   # uv dependencies, tool.ruff, tool.ty, tool.vulture, tool.poe
└── README.md                        # Project documentation & operational runbook
```

### Layer Boundaries
1. **Controllers (`api/`)**: Accept HTTP requests, validate input through Pydantic schemas, verify `AuthContext` scopes, delegate business logic to `services/`, and return response schemas. Never execute raw SQL queries inside route controllers.
2. **Services (`services/`)**: Implement business logic, handle database transactions, perform LWW conflict resolution, and abstract object storage.
3. **Data Layer (`models/`)**: Pure SQLAlchemy ORM declarative definitions.
4. **Schemas (`schemas/`)**: Pydantic v2 models. Always enable `model_config = ConfigDict(from_attributes=True)` where ORM mapping is needed.

---

## 5. Coding & Quality Standards

- **Package Manager**: Exclusively use `uv` for dependency management (`uv sync`, `uv add`, `uv run`).
- **Linting & Formatting**:
  - `ruff check src tests` with rules `["E", "F", "I", "UP", "B", "SIM", "RUF", "T20"]`.
  - `T20` is strictly enabled: Zero `print()` or `pprint()` calls permitted in `src/`. Use structured logging or FastAPI exceptions.
  - `ruff format --check src tests` must pass cleanly.
- **Static Typing**:
  - Strict type checking via `uv run ty check src tests`. All function arguments and return types must be fully annotated.
- **Dead Code Detection**:
  - `uv run vulture src tests` must pass cleanly at `min_confidence = 80`.
- **Database Engine & Transactions**:
  - Never instantiate unmanaged database sessions. Always use `async with db.begin():` or the `get_db` FastAPI dependency.

---

## 6. Pre-Submission Checklist for AI Agents

Before submitting or reporting any changes in `Backend/`, the AI Agent MUST run and verify:

1. [ ] `uv run poe check` runs with **0 errors, 0 warnings, 0 failed tests**.
2. [ ] `uv run ruff check src tests` passes cleanly.
3. [ ] `uv run ty check src tests` reports zero type errors.
4. [ ] `uv run vulture src tests` finds zero dead code items.
5. [ ] `uv run pytest -v` runs all 60 tests cleanly (including `tests/test_telemetry_dropin.py` for OAuth2 Implicit/Device Flow, WebSocket pre-accept HTTP `401`/`400` denials, and redirect URI hardening).
6. [ ] No debug flags, test tokens, mock code bypasses, hardcoded secrets, personal domains/IPs, or proprietary third-party brand names exist.
7. [ ] OAuth2 consent session cookie (`pawsitive_oauth2_session`, `type="oauth2_consent_session"`) remains strictly isolated to `/oauth2/*` and rejected by diary/admin APIs (zero privilege escalation), and WebSocket denials always return true pre-accept HTTP `401`/`400` via `send_denial_response` (never `403`).
