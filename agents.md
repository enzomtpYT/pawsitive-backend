# HealthPlatform Backend (`Backend`) – Strict AI Agent Guidelines & Architecture Rules

> **CRITICAL DIRECTIVE FOR ALL AI AGENTS (Gemini, Claude, Copilot, Cursor, etc.)**:
> This document defines the mandatory architectural invariants, security rules, privacy constraints, and coding standards for the `Backend/` directory. **You must strictly obey every instruction in this file without exception.**

---

## 1. Project Identity & Architecture Mandate

- **Project Name**: **HealthPlatform Backend** (`healthplatform-backend`).
- **Core Role**: Asynchronous, local-first cloud synchronization, dual-format backup/restore, photo media deduplication, and OAuth2/OIDC/API token server for **Pawsitive** and wearable heart-rate integrations.
- **Python Standard**: Strictly **Python 3.12+** using modern type syntax (`X | Y` union operators, `list[T]`, `dict[K, V]`, `type` aliases).
- **Submodule Coordination**: `Backend/` is an independent Git submodule wired to `https://github.com/enzomtpYT/HealthPlatform-Backend`. Commit changes inside `Backend/` first with Conventional Commits before updating the parent monorepo pointer.

---

## 2. Security, Privacy & Zero-Telemetry Mandate

Under NO circumstances may an AI agent introduce or suggest any of the following:

1. **NO Third-Party Telemetry**: Strictly forbid Sentry, Datadog, Google Analytics, Firebase, or external telemetry phone-home trackers.
2. **NO Hardcoded Credentials or Production Bypasses**:
   - Never commit API secrets, client secrets, passwords, or encryption keys in git-tracked files.
   - All secrets must load from environment variables via `src.core.config.Settings`.
   - Mock OAuth code exchanges (`mock_code_*`) are strictly forbidden in production (`settings.environment == "production"`).
3. **Scope-Enforced Authorization**:
   - Every protected API route must enforce granular scopes via `Depends(require_scope("..."))`.
   - Personal Access Tokens (`hp_pat_...`) must be cryptographically hashed (SHA-256) before storing in the database.
4. **Data Isolation**:
   - Every database query in services must filter strictly by authenticated `user_id`. Never allow cross-tenant data leakage.

---

## 3. Local-First & Synchronization Invariants

The backend serves as a deterministic cloud replica for local-first clients (Android mobile app, Web dashboard):

### Persistence Rules
- **Primary Keys**: Every syncable entity (`day_entries`, `categories`, `custom_tags`, `custom_palettes`, `reminders`) utilizes client-generated **UUIDv4** strings. Never assign auto-incrementing integer IDs to syncable models.
- **Timestamps**:
  - Timestamps are strictly stored as **integer milliseconds in UTC** (`int` / `BigInteger`).
  - Every syncable entity must maintain `created_at` and `updated_at`.
- **Soft Deletion (`is_deleted`)**:
  - When clients or users delete items, records must not be immediately purged; set `is_deleted = True` and bump `updated_at` so deletion propagates cleanly to other synchronized devices.
- **Last-Write-Wins (LWW) Conflict Resolution**:
  - In `POST /api/v1/sync/push` and `POST /api/v1/sync/entries/push`, compare incoming `item.updated_at` against existing `record.updated_at`.
  - Only update the database record if `incoming.updated_at >= existing.updated_at`.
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
│   │   └── v1/                      # Versioned API routes (auth, sync, backup, media, settings)
│   ├── core/                        # Central configuration, DB engine & crypto primitives
│   │   ├── config.py                # Pydantic Settings (.env loader)
│   │   ├── database.py              # Async SQLAlchemy engine, session maker, Base
│   │   └── security.py              # JWT generation/decoding, token hashing, now_ms
│   ├── models/                      # SQLAlchemy DeclarativeBase ORM entities
│   │   ├── entry.py                 # DayEntry, PhotoMetadata
│   │   ├── taxonomy.py              # Category, CustomTag, CustomPalette, Reminder
│   │   └── user.py                  # User, OAuthIdentity, ApiToken, UserSettings
│   ├── schemas/                     # Pydantic v2 validation and serialization schemas
│   │   ├── auth.py                  # Token schemas, OAuth URLs, PAT requests
│   │   ├── backup.py                # v2 snapshot & legacy backup schemas
│   │   ├── entry.py                 # DayEntry & Photo schemas
│   │   ├── sync.py                  # Unified sync push/pull request & response payloads
│   │   └── taxonomy.py              # Categories, tags, palettes, settings schemas
│   ├── services/                    # Business logic & external storage drivers
│   │   ├── auth_service.py          # OAuth2 providers, JWT lifecycle, PAT handling
│   │   ├── backup_service.py        # Import/export format conversion & normalization
│   │   ├── storage_service.py       # Pluggable Local/S3 storage backend with SHA-256 deduplication
│   │   └── sync_service.py          # LWW batch persistence & delta query engine
│   └── main.py                      # FastAPI application factory, CORS, exception handlers
├── tests/                           # Async pytest integration test suite
│   ├── conftest.py                  # Isolated SQLite test engine fixture & clients
│   ├── test_backup.py               # Dual-format import/export test cases
│   ├── test_health_and_auth.py      # OAuth2, PAT scopes, JWT test cases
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
5. [ ] `uv run pytest -v` runs all 10 tests cleanly.
6. [ ] No debug flags, test tokens, mock code bypasses, or hardcoded secrets exist.
