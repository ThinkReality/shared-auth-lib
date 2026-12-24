# Changelog

All notable changes to shared-auth-lib will be documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.88.0] - 2026-12-25

Pins tr-shared-lib v0.116.0 (floor `>=0.116.0`): Celery results off by default. No change to this library's own code.

**Consumer action:** bump both pins together (tr-shared-lib v0.116.0, shared-auth-lib v0.88.0) in the service's
relock commit; pass `result_backend` to `create_celery_app` only if the service reads task results by id.

## [0.87.0] - 2026-11-04

Pins tr-shared-lib v0.115.0 (floor `>=0.115.0`). Env-only config and hermetic tests (plan
`2026-10-29-env-only-config-hermetic-tests.md`, task S1).

### Changed
- **Breaking:** `install_standard_middleware` reads `AuthLibSettings` once, at install, and passes the secret, the
  bypass flag and the tolerance to `GatewayHMACMiddleware`; its `hmac_secret` and `hmac_tolerance_seconds` parameters
  are gone. `AUTH_LIB_DEV_MODE_BYPASS=true` outside development now fails at startup instead of failing auth on
  every request.
- **Breaking:** `GatewayHMACMiddleware(app, secret, dev_mode_bypass, tolerance_seconds, ...)` takes all three as
  required arguments and reads no settings.
- **Breaking:** `verify_signature` takes a required `tolerance_seconds`; `TIMESTAMP_TOLERANCE_SECONDS` is deleted, so
  `AUTH_LIB_GATEWAY_TIMESTAMP_TOLERANCE` is the one default.
- **Breaking:** `AuthLibSettings` reads no `.env` file, only the process environment.
- **Breaking:** `AUTH_LIB_DEV_ROLES`, `AUTH_LIB_DEV_PERMISSIONS` and `AUTH_LIB_DEV_MODULES` are `CsvList`:
  comma-separated; a JSON list fails.
- The test suite takes its environment from tr-shared-lib's `POLICY_ENV`.

### Added
- `shared_auth_lib.testing.assert_app_refuses_dev_bypass(repo_root)`: runs `python -c "import app.main"` with the
  bypass on and asserts a non-zero exit with the refusal. Each HMAC service's startup test calls it.
- `DEV_BYPASS_REFUSAL` in `shared_auth_lib.config`, the one copy of the refusal text.
- G18 (`assert_no_dotenv_loading`) and G21 (`assert_settings_are_env_safe`) self-tests.

**Consumer action:** bump both pins together (tr-shared-lib v0.115.0, shared-auth-lib v0.87.0) in the service's
relock commit; drop `hmac_secret=` from `install_standard_middleware`; set any `AUTH_LIB_DEV_*` list value
comma-separated.

## [0.86.0] - 2026-10-29

Pins tr-shared-lib v0.114.0.

### Changed
- **Breaking:** `AUTH_LIB_DEV_MODE_BYPASS=true` is refused unless `ENVIRONMENT=development`. `test` used to be
  allowed, so a developer `.env` with the flag on (`AuthLibSettings` reads `.env` itself) bypassed HMAC and
  `require_auth` in every local test run while CI, which has no `.env`, did not. Tests sign requests with
  `shared_auth_lib.testing.signed_client`.

**Through the pin (breaking for services):** the error-code guard checks category, the raising class's category and
runtime-built codes; `BadGatewayError` and `ServiceCache` are added; lib-domain codes are renamed. See tr-shared-lib
0.114.0.

**Consumer action:** bump both pins together (tr-shared-lib v0.114.0, shared-auth-lib v0.86.0) in the change that
renames the codes the guard reports and replaces `app/core/redis.py` with one `ServiceCache(...)`. A local `.env`
with `AUTH_LIB_DEV_MODE_BYPASS=true` now fails a test run at startup; set it to `false`.

## [0.85.0] - 2026-10-29

Pins tr-shared-lib v0.113.0. No code change in this library: it raises the shared exceptions only with its own
`AUTHLIB_*` codes, and builds no health router.
**Breaking for services, through the pin:** `create_health_router(..., *, engine, redis)` takes getters and owns the
probes (`db_check`/`redis_check` are gone), `ComponentCheck.error` and `BaseAPIException.to_dict()` are removed, and a
shared exception raised without `code=` renders `{P}_{CATEGORY}_000`.

**Consumer action:** bump both pins together (tr-shared-lib v0.113.0, shared-auth-lib v0.85.0) in the same change
that moves each service's `create_health_router` call to `engine=`/`redis=`.

## [0.84.0] - 2026-10-28

Pins tr-shared-lib v0.112.0: every error code the library mints for itself carries the service prefix
(`{P}_VALIDATION_000`, `{P}_INTERNAL_000`, `{P}_CONFLICT_000`, `{P}_HTTP_<status>`), and Starlette's own 404/405 get
the canonical envelope. **Breaking:** `register_exception_handlers(app, *, code_prefix)` requires the prefix.
No code change in this library. `install_standard_middleware` installs `GlobalErrorHandlerMiddleware` and
`UnstorableTextMiddleware`, which read that prefix from the app, so a service must call the registrar as before.

**Consumer action:** bump both pins together (tr-shared-lib v0.112.0, shared-auth-lib v0.84.0), and pass
`code_prefix=` to the one `register_exception_handlers` call in `main.py` and to test apps that build the stack.

## [0.83.0] - 2026-10-27

Pins tr-shared-lib v0.111.0:
- adds `assert_no_raw_http_exceptions` to `tr_shared.testing`, a guard that fails when app code constructs a raw
  `HTTPException` (directly, through an import alias or through a subclass);
- **breaking:** `create_rate_limit_dependency` requires `code=` and raises `RateLimitError` under it, and
  `RateLimitError` takes optional `headers`.
No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.111.0, shared-auth-lib v0.83.0), and pass `code=` at
every `create_rate_limit_dependency` call site.

## [0.82.0] - 2026-10-27

Pins tr-shared-lib v0.110.0: adds `assert_not_found_names_a_resource` to `tr_shared.testing`, a guard that fails
when a `NotFoundError` is given a sentence instead of a resource name.
No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.110.0, shared-auth-lib v0.82.0).

## [0.81.0] - 2026-10-26

Pins tr-shared-lib v0.109.0: adds `ContentTooLargeError` (413, `CONTENT_TOO_LARGE_001`) to `tr_shared.exceptions`.
No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.109.0, shared-auth-lib v0.81.0).

## [0.80.0] - 2026-10-26

Pins tr-shared-lib v0.108.0: the idle-connection check is one simple-protocol `SELECT 1` bounded by
`DB_IDLE_PING_TIMEOUT_SECONDS` (0.5 s), and `asyncpg>=0.32.0`, so a statement that times out on a stalled
connection frees its checkout. No code change in this library.

### Changed
- `test_crm_core_can_fail_inside_the_auth_budget` adds `DB_IDLE_PING_TIMEOUT_SECONDS` to crm-core's worst case:
  a checkout can wait for a free connection, an idle one's ping and a new connection, in that order. 2 + 0.5 + 3 =
  5.5 s, under `AUTH_CONTEXT_REQUEST_TIMEOUT_SECONDS` (6 s).

**Consumer action:** bump both pins together (tr-shared-lib v0.108.0, shared-auth-lib v0.80.0). Each service's lock
moves to asyncpg 0.32.0.

## [0.79.0] - 2026-10-25

Pins tr-shared-lib v0.107.0 (`LoggingMiddleware` logs `user_id` from the `AUTHENTICATED_USER_ID` request-state key; `DurableEventPublisher` drops its `source_service` parameter). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.107.0, shared-auth-lib v0.79.0). Remove any `source_service=` argument to `DurableEventPublisher` first, or the call raises `TypeError`.

## [0.78.0] - 2026-10-24

Pins tr-shared-lib v0.106.0, which adds `RESOLVED_CLIENT_IP` and `assert_no_local_client_ip_derivation`. The guard
now runs over this package (`tests/test_client_ip_has_one_source.py`); it would have caught the `require_auth`
reader below.

### Fixed
- `require_auth` audited `auth_failure.source_ip` from `X-Forwarded-For`, which the Railway edge overwrites with the
  gateway's egress IP, so every failure logged the gateway. It now uses `tr_shared.client_ip`, the fleet rule.

### Removed
- The `tr-shared-lib[monitoring]` dev dependency. It existed to exercise the `RateLimitMiddleware` branch of
  `install_standard_middleware`, which 0.76.0 removed.

## [0.77.0] - 2026-10-21

Pins tr-shared-lib v0.105.0, which now owns `client_ip` and uses it in `LoggingMiddleware`.

### Removed (breaking)
- `shared_auth_lib.client_ip` and the `client_ip` re-export. The rule moved to `tr_shared.client_ip` so tr-shared-lib's
  request log and webhook router can use it too; shared-auth-lib depends on tr-shared-lib, never the reverse. Import
  `from tr_shared.client_ip import client_ip, GATEWAY_VERIFIED`. Behaviour is unchanged.

## [0.76.0] - 2026-10-20

Pins tr-shared-lib v0.104.0, which deletes `RateLimitMiddleware` and adds `HttpHeader.BFF_TOKEN`.

### Removed (breaking)
- `install_standard_middleware(rate_limit=...)`. The slot installed tr-shared-lib's `RateLimitMiddleware` before
  `GatewayHMACMiddleware`, where every caller behind the gateway shares one edge IP, so its limit was one bucket for
  the whole platform. No service passes it since the 2026-10-20 media and WAM changes. tr-shared-lib v0.104.0 deletes
  the middleware itself.

## [0.75.0] - 2026-10-19

Pins tr-shared-lib v0.103.0, whose `create_rate_limit_dependency` now requires an `identifier` FastAPI dependency.

### Added
- `client_ip(request)`: `X-Original-IP` when the request passed gateway HMAC verification, else the edge-set
  `X-Real-IP`, else the socket peer. `X-Original-IP` is not covered by the signature, so it is believed only on a
  verified request; behind Railway the socket peer is the edge proxy, which is why `X-Real-IP` comes before it.
- `GatewayHMACMiddleware` marks a request it verified (`request.state.gateway_verified`); dev-mode bypass and
  skip-listed paths are never marked.
- `user_rate_limit_key` (depends on `require_auth`) and `client_rate_limit_key`: identifiers for
  `create_rate_limit_dependency(limiter, identifier=...)`.

**Consumer action:** bump both pins together (tr-shared-lib v0.103.0, shared-auth-lib v0.75.0) and pass
`identifier=` at every `create_rate_limit_dependency` call site in the same change.

## [0.74.0] - 2026-10-19

Pins tr-shared-lib v0.102.0 (`ServiceHTTPClient(transport=...)` accepts an `httpx` transport, so tests can stub third-party HTTP at the transport). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.102.0, shared-auth-lib v0.74.0).

## [0.73.0] - 2026-10-18

Pins tr-shared-lib v0.101.0 (`BaseRepository.soft_delete` raises `TypeError` on a model with no `deleted_at` instead of returning `True` for an untouched row). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.101.0, shared-auth-lib v0.73.0).

## [0.72.0] - 2026-10-17

Pins tr-shared-lib v0.100.0 (`resolve_vault_secrets` reads through `VaultService.read_secret` and inherits its timeout; G5 `assert_no_auth_chain_bypass` accepts `auth_dependencies` and `auth_middleware`). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.100.0, shared-auth-lib v0.72.0).

## [0.71.0] - 2026-10-17

Pins tr-shared-lib v0.99.0 (every lib Redis client through the pool builder: `EventProducer`, `EventConsumer`, idempotency middleware and webhook guard; `EventProducer.set_redis` removed; `InMemoryIdempotencyChecker(redis_url=...)`). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.99.0, shared-auth-lib v0.71.0) and apply the tr-shared-lib 0.99.0 consumer actions.

## [0.70.0] - 2026-10-17

Pins tr-shared-lib v0.98.0 (shared Redis client and `StandardRedisAdapter` rebuilt per event loop). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.98.0, shared-auth-lib v0.70.0).

## [0.69.0] - 2026-10-16

Roles and permissions are checked against their single source when a check is built or run, so every service is
covered without a per-service drift test.

- **Breaking:** `require_any_role` and `AuthContext.has_any_role` accept only `SystemRole` members. A bare string,
  even a valid one like `"admin"`, raises `TypeError`. `SYSTEM_ROLES` is the list to pass for "any system role".
- **Breaking:** `require_permission`, `require_capability` and `AuthContext.has_permission` raise `ValueError` for a
  name that is not in `ALL_PERMISSIONS`. The factories raise at construction, so a typo fails at import, not as a
  permanent 403. `permission_granted` stays a plain matcher and accepts any name.
- Adds `HR_RECRUITMENT_POSTING_DELETE` (`recruitment:posting:delete`). tr-people-finance gated a route on it while it
  was missing from the catalog, so the route returned 403 for every caller.

**Consumer action:** pin shared-auth-lib v0.69.0 (tr-shared-lib stays v0.97.0). Pass `SystemRole` members, not
strings, to role checks. Delete `tests/architecture/test_phase_g_role_drift.py`.

## [0.68.0] - 2026-10-16

Pins tr-shared-lib v0.97.0. `GatewayHMACMiddleware` gets its replay client from `tr_shared.redis.LoopBoundRedis`
instead of its own copy of the same per-event-loop logic. Behaviour is unchanged.

**Consumer action:** bump both pins together (tr-shared-lib v0.97.0, shared-auth-lib v0.68.0).

## [0.67.0] - 2026-10-16

Pins tr-shared-lib v0.96.0 (`tr_shared.testing.roundtrip_database`). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.96.0, shared-auth-lib v0.67.0).

## [0.66.0] - 2026-10-15

Pins tr-shared-lib v0.95.0 (G16 `assert_every_test_file_has_a_lane`). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.95.0, shared-auth-lib v0.66.0).

## [0.65.0] - 2026-10-15

Pins tr-shared-lib v0.94.2 (the test plugin's Postgres counts as ready only once its final server is up; a cold
Supabase container could otherwise kill the first statement). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.94.2, shared-auth-lib v0.65.0).

## [0.64.0] - 2026-10-15

Pins tr-shared-lib v0.94.1 (the test plugin runs on `supabase/postgres:17.6.1.178` as the non-superuser `postgres`
role with staging's extension layout and real Vault; item 15). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.94.1, shared-auth-lib v0.64.0).

## [0.63.0] - 2026-10-14

Pins tr-shared-lib v0.93.0 (the testing plugin no longer clones an unused database for the pytest-xdist
controller; item 16). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.93.0, shared-auth-lib v0.63.0).

## [0.62.0] - 2026-10-13

Pins tr-shared-lib v0.92.0 (`listing_internal.listing_owners_batch()` S2S contract, Phase R5). No code change
in this library; it does not use the listing contracts.

**Consumer action:** bump both pins together (tr-shared-lib v0.92.0, shared-auth-lib v0.62.0).

## [0.61.0] - 2026-10-12

The HMAC replay check always fails closed (T-37). Pins tr-shared-lib v0.91.0.

### Changed (BREAKING)

- **An unreachable replay store answers 503 `AUTHLIB_SERVICE_UNAVAILABLE_002` with
  `Retry-After`.** It used to let the signed request through unchecked (the default) or, with
  `replay_protection_fail_open=False`, answer 403 `AUTHLIB_AUTH_010`, the same code as a real
  replay. The body is rendered by `tr_shared.middleware.exception_handlers.base_api_exception_handler`
  from a `ServiceUnavailableError`, so it carries the request's correlation id and the same shape
  as `AUTHLIB_SERVICE_UNAVAILABLE_001`. `Retry-After` is `UNAVAILABLE_RETRY_AFTER_SECONDS`.
- **`replay_protection_fail_open` is removed** from `GatewayHMACMiddleware` and
  `install_standard_middleware`. Passing it raises `TypeError` at startup.
- **`hmac_stats["replay_check_skipped"]` is renamed `failure_replay_store_unavailable`** and now
  counts toward `failure_rate`. The log event `hmac_replay_check_skipped` is renamed
  `hmac_replay_store_unavailable`.

**Consumer action:** bump both pins together (tr-shared-lib v0.91.0, shared-auth-lib v0.61.0).
tr-whatsApp-marketing-agent drops `replay_protection_fail_open=False` from `app/main.py` and
deletes `tests/integration/api/test_replay_protection_fail_closed.py`. A test that sends a signed
request now needs a reachable Redis, so it belongs in the integration lane.

## [0.60.0] - 2026-10-11

Pins tr-shared-lib v0.91.0 (`tr_shared.testing.fixtures.tr_engine` is built by the production engine
factory, T-46). No code change in this library; it does not use `tr_engine` or `tr_session`.

**Consumer action:** bump both pins together (tr-shared-lib v0.91.0, shared-auth-lib v0.60.0).

## [0.59.0] - 2026-10-11

`install_standard_middleware` installs tr-shared-lib's `UnstorableTextMiddleware` (T-43), inside
Identity and outside Idempotency. A request carrying text Postgres cannot store (NUL, lone
surrogates) in its path, query or JSON/urlencoded body is now a 422 `VALIDATION_ERROR` instead of
reaching the database as a paged 500. An unsigned request still gets its 401/403 first, and the 422
never claims an idempotency key. Pins tr-shared-lib v0.90.0.

**Consumer action:** bump both pins together (tr-shared-lib v0.90.0, shared-auth-lib v0.59.0). The
seven factory services get the layer with no code change; tr-api-gateway (no factory) adds it by
hand in its relock commit.

## [0.58.0] - 2026-10-11

Pins tr-shared-lib v0.89.0 (log masking removed from `tr_shared.logging`, T-35). No code change in
this library; it never imported the removed helpers.

**Consumer action:** bump both pins together (tr-shared-lib v0.89.0, shared-auth-lib v0.58.0).
tr-content-platform's relock deletes its redaction-pinning test.

## [0.57.0] - 2026-10-09

Pins tr-shared-lib v0.88.0 (the swallowed-DB-error guard follows typed calls into project code
instead of matching names, T-44). No code change in this library.

**Consumer action:** bump both pins together (tr-shared-lib v0.88.0, shared-auth-lib v0.57.0).
The new guard runs in each service's `test_db_errors_reach_the_boundary.py`; the relock adds the
services' exemptions (people-finance 1, WAM 2, media 1, crm-core 2, realty 2). shared-auth-lib is
not scanned by that guard.

## [0.56.0] - 2026-10-09

Leads are closed, never deleted. Pins tr-shared-lib v0.87.0.

### Removed

- **`LEAD_DELETE` (`"lead:delete"`)** and its registry entry. Lead-management removed the lead
  delete route that was its only gate (#141), and no frontend or service code references it. A
  test pins that the registry carries no lead-delete permission.

**Consumer action:** none in code. tr-crm-core's `sync_permission_catalog` deactivates any
permission missing from `ALL_PERMISSIONS` on its next run, so `lead:delete` is turned off
without a role cleanup. Bump both pins together (tr-shared-lib v0.87.0, shared-auth-lib
v0.56.0).

## [0.55.0] - 2026-10-07

The HMAC replay check works on every event loop, and a non-ASCII signature is a 403, not a 500.
Pins tr-shared-lib v0.86.0.

### Fixed

- **A non-ASCII `X-Gateway-Signature` answers 403 `AUTHLIB_AUTH_009`.** `verify_signature`
  compared `str` values with `hmac.compare_digest`, which raises `TypeError` on non-ASCII
  input, so any client could turn a signed route into a pre-auth 500 and a Slack page on all
  seven HMAC services. It now uses `tr_shared.security.constant_time_equals`. Ruff `TID251`
  bans `hmac.compare_digest` and `secrets.compare_digest` in this package.
- **A replayed signature is rejected on any event loop.** The middleware was handed one Redis
  client built on whatever loop came first. On any other loop (a new loop per request under
  `TestClient`, a reloaded worker) every replay check failed with `Event loop is closed`,
  failed open, and let the replay through. The middleware now builds its own pooled client
  through `tr_shared.redis.pool.build_connection_pool` and rebuilds it when the running loop
  changes. Timeouts are 1 s (`REPLAY_REDIS_TIMEOUT_SECONDS`), so a hung Redis costs a signed
  request at most 1 s instead of stalling it.
- **A skipped replay check is no longer counted as a success.** When Redis fails, the request
  is logged as `hmac_replay_check_skipped` and counted in the new `hmac_stats` key
  `replay_check_skipped`. It counts toward `total`, not toward `failure_rate`. In fail-closed
  mode the 403 `AUTHLIB_AUTH_010` now says "Replay protection unavailable" and is no longer
  counted as a replay.

### Changed (BREAKING)

- `install_standard_middleware(hmac_redis_url=...)` replaces `hmac_redis_client=`. Still
  required, no default.
- `GatewayHMACMiddleware(redis_url=...)` replaces `redis_client=`. A URL that is not
  `redis://` raises `ValueError` at construction.
- `redis` is now a runtime dependency, through `tr-shared-lib[http,logging,redis]`.
- Internal `tr-shared-lib` pin moves to `v0.86.0`, and the dependency floor to `>=0.86.0`.

### Consumer action

- Pass `hmac_redis_url=settings.REDIS_URL` (content: `settings.redis_url`). Delete the
  import-time `Redis.from_url(...)` client, the lead-management and people-finance lifespan
  client and its close, and WAM's `_LazyHmacRedis` proxy.
- Fail-open stays the default. Fail-closed is a separate ticket (T-37), together with the
  unit lane, which sends signed requests with no Redis.
- Any future pool-level retry in tr-shared-lib must not retry this `SET NX`: a resent claim
  whose first reply was lost reads as a replay and would 403 a valid request.

## [0.54.0] - 2026-10-03

Pin-only. tr-shared-lib v0.85.0 gives sync SQLAlchemy engines the same outage contract as async
engines and adds two guards that keep database errors at the boundary. No code here changes:
this package uses neither a sync engine nor the removed function. What consumers of the stack see
once they relock:

- **Breaking:** `tr_shared.db.install_transaction_statement_timeout` is removed. A sync engine is
  prepared with `prepare_sync_engine(engine, *, service_name, statement_timeout_seconds)`, built
  with `poolclass=OutageTypedQueuePool` or `NullPool`; realty and WAM are the callers;
- on a prepared sync engine, a failed connect (a wrong password included), a lost connection, a
  statement over its cap and a pool wait raise `DatabaseUnavailableError` / `DatabaseTimeoutError`;
- new `tr_shared.db.DATABASE_OUTAGE_ERRORS` and `set_local_statement_timeout_sql()`;
- new `tr_shared.testing.guards.assert_no_swallowed_db_errors` and `assert_no_flattened_errors`.

## [0.53.0] - 2026-10-02

A crm-core outage is now a 503, not a logout.

### Fixed

- `AuthContextClient` raises the new `AuthContextUnavailableError` when crm-core cannot
  answer: circuit open, any HTTP error status other than an enveloped 404, timeout,
  connect error, or a payload that does not validate as `AuthContext`. Each of these
  used to raise `AuthContextNotFoundError`, so `require_auth` answered 401
  `AUTHLIB_AUTH_002` and the frontend logged the user out during an outage.
- `require_auth` and `optional_auth` map it to 503 `AUTHLIB_SERVICE_UNAVAILABLE_001`
  with `Retry-After` set from `tr_shared.contracts.UNAVAILABLE_RETRY_AFTER_SECONDS`.
  It is logged as `auth_context_unavailable`, never as an `auth_failure` audit event.

### Changed (BREAKING)

- `AuthContextNotFoundError` means only one thing: crm-core answered 404 with the
  canonical `{"error": {...}}` envelope. A 404 with any other body (a wrong host behind
  `AUTH_LIB_CRM_CORE_URL`) is unavailable, so it answers 503 where it used to answer 401.
- A malformed auth-context payload (a crm-core contract bug) answered 401 and now
  answers 503. It is still logged with `exc_info` and still counts against the circuit.
- `optional_auth` no longer returns `None` when crm-core is unreachable; it answers 503.
  Its only consumers are the `get_optional_*` helpers in content-platform and media,
  which no route calls.
- The auth-context request timeout goes from 5 s to 6 s, and is now the module
  constant `AUTH_CONTEXT_REQUEST_TIMEOUT_SECONDS`. It must exceed crm-core's pool wait
  plus DB connect timeout (`tr_shared.contracts.db_pool`), and
  `tests/test_timeout_budget_order.py` enforces that.
- Internal `tr-shared-lib` pin moves to `v0.84.0`, and the dependency floor to
  `>=0.84.0`.

### Removed (BREAKING)

- `AuthLibSettings.AUTH_CONTEXT_REQUEST_TIMEOUT` (env
  `AUTH_LIB_AUTH_CONTEXT_REQUEST_TIMEOUT`) and `AuthContextClient(timeout=)`. No
  service set either one. `AuthLibSettings` uses `extra="ignore"`, so a Railway
  variable still set to the old name is silently ignored.

## [0.52.0] - 2026-09-30

Pin-only. tr-shared-lib v0.83.0 makes service-to-service calls carry the bound correlation id.
No code here changes: `AuthContextClient` already receives the id from `require_auth`
(`identity.correlation_id`) and sends it, and this package uses neither changed client (it imports
only `CircuitBreaker`). What consumers of the stack see once they relock:

- `IntegrationConfigClient` sends `X-Correlation-ID` on every request, from the bound id, and its
  `get_config` no longer takes `correlation_id`; a caller that passed it must stop;
- `ServiceHTTPClient` takes the header from the new `tr_shared.http.correlation.correlation_headers()`
  instead of its own copy, with the same behaviour (an explicit header still wins);
- the `integration_secrets_fetched` audit line carries the bound id, or null when none is bound,
  instead of an empty string.

## [0.51.0] - 2026-09-30

Pin-only. tr-shared-lib v0.82.0 rewrites `CorrelationIDMiddleware` and `LoggingMiddleware` as pure
ASGI middlewares and joins request logs to Celery task logs by one correlation id. No code here
changes: `install_standard_middleware` builds the same stack with the same class names and
constructor arguments, and `request.state.correlation_id`, which `IdentityExtractionMiddleware`
reads, is still set. What consumers of the stack see once they relock:

- an incoming `X-Correlation-ID` that does not match `^[A-Za-z0-9-]{1,64}$` is replaced by a UUID4;
  the response header carries the id the request was logged under. `GatewayHMACMiddleware` still
  echoes the raw incoming header in its own error bodies, so for an invalid id that body shows the
  rejected value, not the replacement;
- `LoggingMiddleware` logs `request_started`, `request_completed` and `request_failed` through
  structlog with `duration_ms`, `status_code`, `correlation_id`, `tenant_id` and `client_ip` as
  event keys;
- stdlib log records now carry their `extra=` fields in the output, and `create_celery_app` requires
  the keyword arguments `log_level` and `log_format`, so a service must pass both in the same change
  that bumps its pin.

## [0.50.0] - 2026-09-25

### Added

- `LMS_QUIZ_TAKE = "lms:quiz_take"` ("Be assigned LMS quizzes to take"). crm-core's LMS
  decides who can be assigned a quiz by this permission together with `lms:read`, instead
  of by a hardcoded list of role names. `sync-permissions` seeds it and grants it to the
  `admin` / `super_admin` system roles; custom roles get it through the permission API.

## [0.49.0] - 2026-09-25

Pin-only. tr-shared-lib v0.81.0: `CacheService.get_or_set` runs its fetch at most once,
`tr_shared.testing` gains `record_statements` / `describe_statements` /
`assert_session_dependencies_are_function_scoped` / `assert_no_server_default_primary_keys`, and
`BaseModel.id` moves onto `UUIDPrimaryKeyMixin` (no schema change). shared-auth-lib uses none of
these directly; no code here changes.

## [0.48.0] - 2026-09-20

Pin-only. tr-shared-lib v0.80.0 makes every pooled Redis connection proxy-safe
(`ProxySafeConnection` on the single `build_connection_pool`; TCP keepalive; checkout and
write guards for a socket the proxy reset while idle). shared-auth-lib builds no Redis
client — the HMAC replay guard takes one injected by the service, and the Redis-backed
auth-context cache lives in crm-core — so every client it touches inherits the fix from
the service's pool; no code here changes.

## [0.47.0] - 2026-09-20

### Fixed

- `AuthContextClient` deduplicates concurrent in-memory cache misses for the same
  `external_auth_id` (singleflight, `_inflight`). A page load fans out ~6 parallel BFF
  requests; on a cold worker every one of them made its own hop to crm-core
  (`GET /internal/auth-context/{id}`, 650 ms–1.3 s each on staging). Now the first miss
  fetches and the rest await that task. A failed leader propagates to every waiter and
  caches nothing. Mirrors the singleflight crm-core's `AuthContextCacheService` already
  has on its side. No public API change.

### Added

- `testing.Persona.first_name` / `last_name` (default `None`), threaded through
  `FakeAuthContextProvider` into the `AuthContext` it builds. crm-core's name columns are
  NOT NULL, so a service that renders an actor's display name needs a persona that
  carries one; until now each service had to subclass the provider to inject it.

## [0.46.0] - 2026-09-16

Pin-only. tr-shared-lib v0.79.0 makes `BaseModel.id` client-generated (`default=uuid.uuid4`,
no `server_default`) so ORM flushes batch into one INSERT. shared-auth-lib defines no
models; no code here changes. Consumers relocking must apply the autogenerated migration
dropping `DEFAULT gen_random_uuid()` on every `id` column.

## [0.45.0] - 2026-09-15

Pin-only. tr-shared-lib v0.78.1 makes `create_async_engine_factory` keep a client-side
connection pool by default (`AsyncAdaptedQueuePool` 2/8, pre-ping removed, engines
disposed after Celery fork). shared-auth-lib builds no engine; no code here changes.

v0.78.0 is skipped on purpose: it made `tr_shared.config` import SQLAlchemy, and this
package pins `tr-shared-lib[http,logging]` without the `[db]` extra, so its test session
died at collection (`tr_shared.testing` is a `pytest11` entry point). 0.78.1 moves the
pool defaults to `tr_shared.contracts.db_pool`.

## [0.44.0] - 2026-09-11

Pin-only. No shared-auth-lib code changed; the version moves because a tr-shared-lib
bump forces one — uv honours this package's own `[tool.uv.sources]`, so a consumer
pinning tr-shared-lib v0.77.0 while this pins v0.76.0 aborts with conflicting URLs.

tr-shared-lib v0.77.0 removes six unused migration DDL helpers
(`add_fk_deferred`, `CrossSchemaFKError`, `add_check_constraint_deferred`,
`concurrent_index_context`, `dedup_with_table_lock`, `UNDELIVERED_EVENTS_COLUMNS`)
and adds `PortalSlug.CALCOM`. shared-auth-lib imports none of the removed symbols.

## [0.43.0] - 2026-09-09

Pin-only. No shared-auth-lib code changed; the version moves because a tr-shared-lib
bump forces one.

### Changed
- **`tr-shared-lib` pin `v0.75.0` → `v0.76.0`**, which adds the
  `listing_internal.apply_for_owner` S2S contract (Wave 0b of the listing-owner-mapping
  Stage 2 plan).

  This tag exists so consumers can relock at all. uv honours a git dependency's own
  `[tool.uv.sources]`, so shared-auth-lib's internal tr-shared-lib pin must match what
  consumers pin — a consumer moving to `v0.76.0` while this library still pinned
  `v0.75.0` aborts with `conflicting URLs for package tr-shared-lib`. The pairing is a
  requirement, not a convenience; the reverse direction is not symmetric, and 0.42.0
  was released alone for exactly that reason.

  Verified in this repository's own venv rather than from the lockfile: `uv sync
  --reinstall-package tr-shared-lib` moved the installed dist 0.75.0 → 0.76.0 and
  `listing_internal.apply_for_owner()` resolves. `--reinstall-package` is required —
  a git tag resolves to a version string uv already considers installed, so a plain
  `uv sync` is a no-op and leaves the venv on the old code while both `pyproject.toml`
  and `uv.lock` claim the new one.

  Suite unchanged at **304 passed**, identical to the pre-bump baseline.

## [0.42.0] - 2026-09-08

### Added
- **`AUTH_DIRECTORY_MERGE = "auth:directory:merge"`** — the one new permission the
  Stage 2 tenant directory needs (S2).

  The directory's other two routes reuse existing strings honestly: `GET /auth/directory`
  is the User Management screen extended, so it takes `AUTH_USER_MANAGE`; inviting *is*
  creating a user, so `POST /{id}/invite` takes `AUTH_USER_CREATE` — the same string
  `resend-invite` is already gated on, for the same reason. Merging two identities is
  neither. It is hard to undo and no existing string covers it, so it is minted rather
  than borrowed.

  Landed in three places, because a constant is not a permission until all three exist:
  the module constant and its `__all__`, the package-root re-export every call site
  imports from, and the `_registry.py` row — `ALL_PERMISSIONS` is what
  `sync_permission_catalog` seeds `auth_permissions` from, so a constant without a
  registry row never reaches a database.

  **`tr-shared-lib` pin is unchanged at `v0.75.0`.** Deliberate: nothing here needs
  new tr-shared-lib code, and leaving that pin still lets consumers relock without the
  paired tag bump that a tr-shared-lib move would force.

## [0.41.0] - 2026-09-07

Pin-only. No shared-auth-lib code changed; the version moves so consumers have a tag
to point at.

### Changed
- **`tr-shared-lib` pin `v0.74.0` -> `v0.75.0`.**

  Required, not cosmetic. uv honours a git dependency's own `[tool.uv.sources]`, so a
  consumer pinning `tr-shared-lib v0.75.0` while this library still pinned `v0.74.0`
  aborts the resolve with `conflicting URLs for package tr-shared-lib`. The two pins
  must move together, which is why this release exists at all.

  What v0.75.0 brings: `BaseServiceSettings.validate_production_config` now rejects any
  `CORS_ORIGINS` entry that is not `https://`, in production only. Nothing in
  shared-auth-lib reads `CORS_ORIGINS`, so this library is unaffected at runtime — but
  every consumer inherits the guard on relock. See tr-shared-lib CHANGELOG 0.75.0 for
  the six services that must drop their `http://localhost:*` origins before a first
  production cutover.

## [0.40.0] - 2026-09-06

### Added
- `WAM_CONVERSATION_READ` permission (`wam:conversation:read`) — gates the new
  WhatsApp conversation-preview read endpoints in tr-whatsApp-marketing-agent
  (list a connection's leads, read one lead's message thread). Read-only,
  separate from `WAM_SESSION_MANAGE`, matches the existing
  `WAM_BROADCAST_READ` precedent.

## [0.39.0] - 2026-09-04

No code change. The internal `tr-shared-lib` pin moves to `v0.74.0`.

`uv` honours a git dependency's OWN `[tool.uv.sources]`, so this pin must match
what consumers pin or the relock aborts with `conflicting URLs for package
tr-shared-lib`. Cutting a tr-shared-lib tag without also cutting one here is
what produces that failure.

### Changed
- `tr-shared-lib` pinned to `v0.74.0` (adds `BedroomCount` and
  `BaseAPIException(extra=...)`).

## [0.38.0] - 2026-09-03

### Added
- `install_standard_middleware` now forwards `replay_protection_fail_open` to
  `GatewayHMACMiddleware`. The parameter has always existed on the middleware's
  `__init__`, but the factory dropped it — and since the factory is the mandated
  entry point and no service constructs the middleware directly, the flag was
  unreachable fleet-wide. Every service therefore ran fail-open: when the
  replay-protection Redis is unreachable, `_is_replay` swallows the error and
  the request is let through unchecked.
- Omitting the argument leaves the library default (`True`) in force, so this
  release changes no service's behaviour. It makes the posture selectable;
  a service opts in by passing `False`.

## [0.37.3] - 2026-09-03

### Changed
- Internal `tr-shared-lib` pin bumped to `v0.73.0`. Backfilled: this version was
  tagged and released without a CHANGELOG entry.

## [0.37.2] - 2026-09-01

### Changed
- Internal `tr-shared-lib` pin bumped to `v0.72.0` — enables TCP keepalive on
  the Celery broker connection. No shared-auth-lib code changes; this library
  does not use Celery. The bump exists because uv honours a git dependency's
  own `[tool.uv.sources]`, so a consumer moving to `v0.72.0` while this library
  still pinned `v0.71.0` aborts with `conflicting URLs for package
  tr-shared-lib`.

## [0.37.0] - 2026-08-24

### Changed
- Internal `tr-shared-lib` pin bumped to `v0.70.0` — promotes the `Emirate`
  vocabulary to `tr_shared.contracts`. Additive; nothing shared-auth-lib uses
  changed, and there are no shared-auth-lib code changes. The bump exists
  because every consumer pins this library by tag and uv honours a git
  dependency's own `[tool.uv.sources]`: a consumer moving to `v0.70.0` while
  this library still pinned `v0.69.0` aborts the resolve with
  `conflicting URLs for package tr-shared-lib`.

> **Note:** `0.36.0` was released without a CHANGELOG entry. Left as-is rather
> than reconstructed after the fact.

## [0.35.0] - 2026-08-22

### Changed
- Internal `tr-shared-lib` pin bumped to `v0.68.0` — adds the Supabase Vault
  write path (`tr_shared.vault.VaultService`). Additive; nothing shared-auth-lib
  uses changed, and there are no shared-auth-lib code changes. The bump exists
  because every consumer pins this library by tag and uv honours a git
  dependency's own `[tool.uv.sources]`: a consumer moving to `v0.68.0` while
  this library still pinned `v0.67.0` aborts the resolve with
  `conflicting URLs for package tr-shared-lib`.

## [0.34.0] - 2026-08-21

### Changed
- Internal `tr-shared-lib` pin bumped to `v0.67.0` — carries the BREAKING change
  that an unhandled event type is acked rather than dead-lettered, and removes
  `EventConsumer.register_ignored()`. No shared-auth-lib code changes.

## [0.33.1] - 2026-08-17

### Fixed
- Internal `tr-shared-lib` pin bumped to `v0.66.3` — carries the JSON-log
  `exc_info=True` traceback fix (previously silently dropped in production
  logs). No code change in this lib; pin-only release required because every
  consumer pins both libs by tag and uv rejects a mismatched `tr-shared-lib`
  pin between a consumer and its `shared-auth-lib` dependency.

## [0.29.0] - 2026-08-09

### Added
- `permissions.TASK_READ_ALL = "task:read_all"` — row-visibility bypass for
  `GET /tasks` in tr-crm-core. Not a route gate: without it, a caller sees only
  tasks they are `assigned_to`, `created_by`, `assigned_by`, or a co-assignee on.

## [0.26.0] - 2026-08-03

### Added
- `AuthContext.enabled_modules: list[str]` — the tenant's entitlement, default `[]`
  (fail-closed). The field freeze is amended, not bypassed: additions are
  deploy-order-safe under `extra="ignore"`, removals and renames still need the
  scheduled coordinated cut.
- `authz.entitlement.is_module_enabled` / `require_module(Feature)` — the gate.
  Raises `AuthorizationError` `AUTHLIB_AUTH_011`. Marks `_required_modules`, never
  `_required_permissions`.
- `AuthLibSettings.DEV_MODULES` + the `X-Dev-Modules` override header. The dev
  bypass and the signed test client both grant all eight modules by default —
  without this every dev request and every integration test 403s.
- `testing.ModuleExemption` + `testing.assert_module_gates(app, {prefix: Feature},
  exempt_prefixes={prefix: ModuleExemption(...)})`. An exempt prefix asserts that no
  route under it resolves an `AuthContext`; the claim is re-verified on every run.

### Changed
- **BREAKING** `PROPERTY_SCRAPING_CACHE_FLUSH` → `SCRAPING_CACHE_FLUSH`, value
  `property:scraping_cache:flush` → `scraping:cache:flush`. The `property` prefix
  existed only because scraping had no `Feature` member; tr-shared-lib 0.59.0
  added one. Consumers need the crm-core catalog migration `auth_0011`.
- Internal `tr-shared-lib` pin → `v0.59.0`.

## [0.25.0] - 2026-08-03

### Changed
- Internal `tr-shared-lib` pin moved `v0.57.0` → `v0.58.0`, which adds the
  `hr.job_posting.archived` event.

  No shared-auth-lib code touched — this release exists so the pin moves in lockstep.
  `uv` honours a git dependency's OWN `[tool.uv.sources]`, so a consumer pinning
  tr-shared-lib `v0.58.0` while this library still pinned `v0.57.0` aborts the whole
  resolution with `conflicting URLs for package tr-shared-lib`.

  Suite green against the new pin: 273 passed.

## [0.24.0] - 2026-08-03

### Changed
- Internal `tr-shared-lib` pin moved `v0.56.0` → `v0.57.0`, which removes the Layer 2
  DB-monitoring pipeline (`PersistenceMiddleware`, the Redis request buffer, the
  `monitoring` schema models, `monitoring/tasks/`, `PrometheusClient`) and the
  `MONITORING_DB_URL` / `MONITORING_ENABLED` settings.

  No shared-auth-lib code touched — this release exists so the pin moves in lockstep.
  `uv` honours a git dependency's OWN `[tool.uv.sources]`, so a consumer pinning
  tr-shared-lib `v0.57.0` while this library still pinned `v0.56.0` aborts the whole
  resolution with `conflicting URLs for package tr-shared-lib`.

  Suite green against the new pin: 273 passed.

## [0.23.0] - 2026-08-03

### Added
- `shared_auth_lib.testing.route_surfaces`: a fleet-wide test guard,
  `assert_route_surfaces(app, spec, exemptions, minimum)`, that classifies every
  mounted route into one of five disjoint auth families (`business`, `site_key`,
  `public`, `s2s`, `webhook`) and fails on an unguarded route, a route on more
  than one family, a gated route under an HMAC-skipped prefix (checked even
  when the route is exempted — an exemption's `surfaces` claim is about family
  membership only, never HMAC coverage), an exemption whose claimed surfaces no
  longer match, a stale exemption, or two route objects producing the same
  method+path label (a duplicate router mount, which would otherwise silently
  drop one route's classification). Every route, finding and exemption key is
  `"{METHOD} {path}"`, never a bare path — two methods on one path are two
  independent routes and a path-only key would collapse them (last-registered
  method silently wins) or let one exemption cover every method at a path;
  websocket routes (no `methods` attribute) label as `"WS {path}"`. Recursive
  dependency walk (bridge dependencies wrap `require_auth` one level down);
  permission/role detection reads only the `_required_permissions` marker
  attribute, set by `require_permission`/`require_any_role` (see below) and by
  service-local gates using the same convention — no closure inspection, so a
  dependency merely closing over a bare vocabulary string cannot be mistaken
  for a gate. `webhook_prefixes` matching goes through `path_is_skipped`, the
  fleet's one prefix-matching rule, not a second `str.startswith`.
  `SurfaceSpec` asserts `public_paths ⊆ hmac_skip_paths` at construction. Also
  exports `FAMILIES`, `RouteExemption`, `SurfaceSpec`, `classify_route`,
  `route_surface_report` from `shared_auth_lib.testing`. Nothing in the fleet
  consumes this yet — per-service wrappers land in a later task.

### Changed
- `require_permission` and `require_any_role` now set a `_required_permissions`
  marker attribute on the dependency callable they return — additive metadata,
  no request-path behavior change. This is the sole hook
  `shared_auth_lib.testing.route_surfaces` reads to detect a permission/role
  gate; it mirrors content-platform's service-local `has_permission`, which
  already used the same attribute.

## [0.22.0] - 2026-08-02

### Changed
- `openapi_security_from_skip_paths` publishes `not_public` paths under a new
  **`ServiceToken`** scheme (`X-Service-Token`) instead of the bearer + gateway
  schemes. Those routes skip the gateway signature and are gated by a service
  token at the route layer, so the previous output named a credential they never
  use — the narrower form of the very defect this helper exists to fix.

## [0.21.1] - 2026-08-02

### Fixed
- `openapi_security_from_skip_paths` now carries the app's `openapi_tags` into
  the generated schema. It previously omitted them, which silently dropped every
  tag description a service had declared on its `FastAPI(...)` call
  (tr-lead-management declares seven). Read off the app rather than added as a
  parameter — a caller cannot forget what it never has to pass.

## [0.21.0] - 2026-08-02

Gateway contract wave (WG'). The fleet's request stack was assembled by hand at
seven call sites and nothing checked the result. Two of the seven had it
**exactly inverted**, invisibly: dev compose sets `AUTH_LIB_DEV_MODE_BYPASS=true`
so nothing failed locally, and not one test in the fleet asserted middleware
order.

### Added
- **`install_standard_middleware`** (`shared_auth_lib.middleware`) — the one
  assembly order, with three `Slot`s (`OUTERMOST`, `BEFORE_HMAC`, `INNERMOST`)
  for a service's own layers. Each slot is justified by exactly one real
  service; there is deliberately no escape hatch.
- **`openapi_security_from_skip_paths`** (`shared_auth_lib.openapi`) — the
  `/docs` security view derived from the enforcement list via `path_is_skipped`.
  Replaces four divergent variants, one of which stamped a blanket `BearerAuth`
  on `/internal/*`, on site-key routes, and on health probes.

### Behaviour changes on adoption — read before bumping a consumer
- **`hmac_redis_client` is REQUIRED.** A default of `None` silently disables
  replay protection, which is exactly how tr-people-finance and
  tr-realty-data-hub shipped without it. Both gain replay protection when they
  adopt. Signed requests carry a microsecond-precision timestamp, so each
  produces a distinct signature and existing suites are unaffected.
- **`setup_monitoring` must be called BEFORE the factory.** That places
  `MetricsMiddleware` innermost, so its histogram measures route handling rather
  than the whole stack. tr-realty-data-hub's latency semantics change.
- **`LoggingMiddleware` always receives `service_name`.** It defaults to
  `"unknown"`, and tr-content-platform and tr-realty-data-hub never passed it —
  their logs were attributed to nobody. Their `service_name` field changes.
- **The OpenAPI helper emits ONE model, not a superset of the old ones.**
  tr-content-platform's schema changes: skipped paths gain an explicit
  `security: []` (rather than an absent key) and the two gateway header schemes
  appear. Reproducing both prior behaviours would have re-created the divergence
  inside the shared function.

### Fixed
- `APIIdempotencyMiddleware` is now installed INSIDE HMAC. Outside it — where
  tr-lead-management had it — it is a denial-of-service primitive: the Redis key
  is claimed with `SET NX` before authentication and 4xx responses are cached for
  24h, so an unsigned POST with a guessed `Idempotency-Key` poisons that key for
  a day.

## [0.20.0] - 2026-08-02

Authorization convergence (W2'). Two authorization systems existed here and
disagreed, while one declared itself the only one: `require_capability` raised
`AuthorizationError` — canonical envelope, error code, traceable — while
`require_permission` next door raised a bare `HTTPException`, whose handler
stamps `HTTP_403` and leaves the reason as free text. **Every
`require_permission` denial in the fleet violated the Response Shapes rule.**

### Changed
- **BREAKING (wire).** All six `raise HTTPException` sites in
  `dependencies/auth_dependencies.py` now raise `tr_shared.exceptions`
  `AuthenticationError` / `AuthorizationError`, under a new `AUTHLIB_` prefix.
  shared-auth-lib is a library with no owning service, so it needs its own
  prefix; `AUTH_` is not a service prefix and collides with the unprefixed
  `AUTH_001` / `FORBIDDEN_001` defaults in `tr_shared.exceptions`.

  | Code | Status | Condition |
  |---|---|---|
  | `AUTHLIB_AUTH_001` | 401 | no user identity on the request |
  | `AUTHLIB_AUTH_002` | 401 | auth context not found / expired |
  | `AUTHLIB_AUTH_003` | 401 | account inactive |
  | `AUTHLIB_AUTH_004` | 403 | account suspended |
  | `AUTHLIB_AUTH_005` | 403 | `require_permission` denied |
  | `AUTHLIB_AUTH_006` | 403 | `require_any_role` denied |
  | `AUTHLIB_AUTH_007` | 403 | `require_capability` denied (previously no code) |
  | `AUTHLIB_AUTH_008` | 403 | HMAC signature headers missing |
  | `AUTHLIB_AUTH_009` | 403 | HMAC signature invalid |
  | `AUTHLIB_AUTH_010` | 403 | HMAC signature replayed |

  The denial reason moves from `error.message` to `error.detail`, and becomes
  identifiable by `code` rather than by substring match:

  ```
  before  {"error": {"message": "Permission required: user:delete", "code": "HTTP_403"}}
  after   {"error": {"message": "Authorization failed", "code": "AUTHLIB_AUTH_005",
                     "detail": "Permission required: user:delete"}}
  ```

- The three HMAC rejections now go through `build_error_envelope` and carry
  `correlation_id`, which they previously omitted. Their codes were
  `HMAC_MISSING_HEADERS` / `HMAC_INVALID_SIGNATURE` / `HMAC_REPLAY` — unprefixed,
  so they honoured no `{PREFIX}_{CATEGORY}_{NUMBER}` contract.

- Internal `tr-shared-lib` pin bumped `v0.55.0` → `v0.56.0`, which is **required**:
  the 401 keeps its `WWW-Authenticate` challenge only because `BaseAPIException`
  now accepts `headers`. This file is the fleet's only producer of that header.

### Added
- `tests/test_no_raw_httpexception.py` — no `raise HTTPException` anywhere under
  `dependencies/` or `authz/`. Guards the rule, not the six converted sites, so a
  new dependency reaching for `HTTPException` fails immediately by file and line.
  Proven red by mutation before being trusted.

### Fixed
- `tests/test_auth_dependencies.py` builds its app with
  `register_exception_handlers`, as every real service does. Without them the app
  fell back to Starlette's renderer, so these tests asserted a body shape no
  service returns — and would have kept passing while the real envelope regressed.

## [0.19.6] - 2026-08-01

### Changed
- Internal `tr-shared-lib` pin bumped `v0.54.0` → `v0.55.0` (no code change in this library).
  `v0.54.0` was an orphan tag — cut on a pre-squash PR commit, never an ancestor of `main`.
  It is left in place, not re-pointed; `v0.55.0` is the forward release that supersedes it.

## [0.19.5] - 2026-08-01

### Changed
- Internal `tr-shared-lib` pin bumped `v0.53.0` → `v0.54.0` (no code change in this
  library).

### Why
`v0.54.0` adds `tr_shared.phone` (behind the new opt-in `phone` extra) for DLD
owner-phone normalisation. This library's pin has to move for consumers to adopt it —
uv honours a git dependency's own `[tool.uv.sources]`, so a mismatch here aborts
every consumer's `uv lock` with `conflicting URLs for package tr-shared-lib`.

### Migration
None. This library does not use `tr_shared.phone` and deliberately does not add the
extra. Consumers move both pins together:
`bash scripts/upgrade-shared-libs.sh v0.54.0 v0.19.5`.

## [0.19.4] - 2026-07-31

### Changed
- Internal `tr-shared-lib` pin bumped `v0.52.0` → `v0.53.0` (no code change in this
  library).

### Why
`v0.53.0` adds G14: the pytest plugin refuses a run whose interpreter belongs to another
service's `.venv`. This library's pin has to move for consumers to adopt it — uv honours a
git dependency's own `[tool.uv.sources]`, so a mismatch here aborts every consumer's
`uv lock` with `conflicting URLs for package tr-shared-lib`.

### Migration
None. Consumers move both pins together:
`bash scripts/upgrade-shared-libs.sh v0.53.0 v0.19.4`.

## [0.19.3] - 2026-07-31

### Changed
- Internal `tr-shared-lib` pin bumped `v0.51.0` → `v0.52.0` (no code change in this
  library).

### Why
uv honours a git dependency's OWN `[tool.uv.sources]`; it is not overridden by the
top-level consumer's. So this library's internal pin must match what consumers pin,
or `uv lock` aborts with `conflicting URLs for package tr-shared-lib`. Cutting this
tag is therefore not optional bookkeeping — it is what makes `tr-shared-lib v0.52.0`
adoptable by anything at all.

`v0.52.0` carries the test-lane fix (a unit-lane run no longer provisions a
container it cannot use) plus a repo-wide ruff reformat. Nothing in this library's
API is affected.

### Migration
None. Consumers move both pins together:
`bash scripts/upgrade-shared-libs.sh v0.52.0 v0.19.3`.

## [0.19.2] - 2026-07-31

### Changed
- Internal `tr-shared-lib` pin bumped `v0.50.0` → `v0.51.0`, for
  `HttpHeader.ORIGINAL_IP` (no code change in this library).

### Why
Pin-only release. `0.19.1` was never cut — the version string never existed in
`pyproject.toml`, so the gap in this file is real history, not a missing entry.

### Migration
None.

## [0.19.0] - 2026-07-30

### Added
- `shared_auth_lib.permissions.wam` — `WAM_SESSION_MANAGE` (`wam:session:manage`),
  `WAM_BROADCAST_READ` (`wam:broadcast:read`), `WAM_BROADCAST_SEND`
  (`wam:broadcast:send`), all re-exported from `shared_auth_lib.permissions` and
  registered in the permission registry.

### Changed
- `tests/test_signed_header_contract.py` now documents the safe procedure for
  changing `SIGNED_HEADERS`, learned when `X-Site-Id` was added: ship the contract
  change alone (a member present but populated by nobody appends the same `""` on
  both sides, so the canonical string is unchanged in practice), then re-pin and
  deploy the gateway and every downstream service **together**, and only then start
  populating the header. Verify the middle step with a live authenticated request
  through the gateway to every service — 200, not 403.

### Why
The prefix is `wam`, not `whatsapp`, because the prefix must be a member of the
Feature spine (`tr_shared.contracts.taxonomy.Feature.WAM`); `tests/test_permissions.py`
rejects anything else. These gate WAM's *gateway* surface only — its S2S routes live
under `/api/v1/internal/` and are gated by `X-Service-Token`, so they carry no
permission.

Despite its commit message, this release adds **no** new signed header:
`constants/headers.py` is untouched. Only the contract test's documentation changed.

### Migration
Additive. WAM consumes these via `require_permission(...)`; no other service is
affected.

## [0.18.6] - 2026-07-30

### Added
- `shared_auth_lib.site_keys.SiteStatus` — `StrEnum` with `ACTIVE = "active"` and
  `SUSPENDED = "suspended"`. The site-status vocabulary now has one definition,
  beside `hash_site_key`, which is the other half of the same producer/verifier
  contract.

### Why
tr-crm-core ISSUES site keys and owns the site lifecycle; tr-api-gateway VERIFIES
them and enforces that lifecycle. The status vocabulary was declared twice — a
`StrEnum` in crm-core's `TenantSite` model, and in the gateway an untyped
`status: str` plus a private `_SITE_STATUS_ACTIVE = "active"`.

The drift is silent in the dangerous direction. Add a third member in crm-core —
`archived`, say — and the gateway compares it against `"active"`, finds it unequal,
and returns **403 "This site is suspended"** for a site that is not suspended. Wrong
reason, no exception, nothing failing at build or test time in either repo.

This is exactly the failure mode `hash_site_key` was moved here to prevent, as that
module's docstring already states: *"Both import from here so the two can never
drift: a mismatch would not raise, it would simply make every key fail to resolve."*
Hashing was made undriftable; the vocabulary travelling on the same wire, in the same
request, between the same two services, was not (A12).

### Migration
None for this library — additive. Consumers that adopt it should type the boundary,
not just import the name: with `ResolvedSite.status: SiteStatus`, a status the
gateway's copy does not know now **raises at validation** instead of being silently
treated as not-active. That is the intended behavior change (A12 Option A): a version
skew between issuer and verifier is a deployment error and should say so, rather than
telling a healthy site it is suspended. It cannot fail open — an unknown status is
never `ACTIVE` under either behaviour.

## [0.18.5] - 2026-07-30

### Changed
- Internal `tr-shared-lib` pin bumped `v0.49.2` → `v0.49.3` (no code change in
  this lib — pin-only bump so downstream consumers pinning the new
  `tr-shared-lib` tag don't hit `conflicting URLs for package tr-shared-lib`).

## [0.18.1] - 2026-07-29

### Changed
- Internal `tr-shared-lib` pin bumped `v0.48.0` → `v0.48.1` (no code change in
  this lib — pin-only bump so downstream consumers pinning the new
  `tr-shared-lib` tag don't hit `conflicting URLs for package tr-shared-lib`).

## [0.18.0] - 2026-07-29

### Changed (BREAKING)
- `AuthLibSettings.ENVIRONMENT` now reads the platform `ENVIRONMENT` variable
  directly (`validation_alias="ENVIRONMENT"`), not `AUTH_LIB_ENVIRONMENT`. Also
  retyped `str` → `Environment` (from `tr_shared.contracts`, pinned `v0.48.0`).
  `AUTH_LIB_ENVIRONMENT` is no longer read anywhere.

### Why
Two variables for one concept let a service's own bypass validator (reading
`ENVIRONMENT`) pass while this library's guard (reading `AUTH_LIB_ENVIRONMENT`)
saw a different value — a split-brain that could silently disagree.

### Migration
Delete `AUTH_LIB_ENVIRONMENT` from every config surface (compose, `.env`,
conftest). Set the platform `ENVIRONMENT` to one of `development`, `test`,
`staging`, `production` — the library now reads that value.

### Note
`AuthLibSettings.model_config` sets `env_file=".env"`, so after this change the
library reads a bare `ENVIRONMENT=` line from whatever `.env` is in CWD — a new
coupling. Benign post-Task-10 (every service's `.env` now carries the canonical
value), but it is a behaviour change worth knowing about.

## [0.17.6] - 2026-07-29

### Changed
- Internal `tr-shared-lib` pin moved to `v0.48.0` (`BaseServiceSettings.ENVIRONMENT`
  is now typed `Environment`, not `str` — see that release's notes). No behaviour
  change in this library.

## [0.17.5] - 2026-07-29

### Changed
- Internal `tr-shared-lib` pin moved to `v0.47.0` (adds `tr_shared.testing.transaction_guard`
  and `tr_shared.testing.stubs`). No behaviour change in this library.

## [0.17.2] - 2026-07-28

### Changed
- Internal `tr-shared-lib` pin moved to `v0.45.0` (adds `tr_shared.testing`, the
  fleet-wide raw `X-Tenant-ID` header guard). No behaviour change in this library.

### Notes
- The pin must move in lockstep with consumers. `uv` honours a git dependency's own
  `[tool.uv.sources]`, so a consumer on `tr-shared-lib v0.45.0` against a
  `shared-auth-lib` still pinning `v0.44.0` aborts with
  `conflicting URLs for package tr-shared-lib`. That is why this release exists.

## [0.17.1] - 2026-07-27

### Changed
- Internal `tr-shared-lib` pin moved to `v0.44.0` (the `Environment` vocabulary
  SSOT release). No behaviour change in this library.

### Why
uv honours a git dependency's own `[tool.uv.sources]`, so a consumer pinning
`tr-shared-lib v0.44.0` while this library still pinned `v0.43.0` aborts with
`conflicting URLs for package tr-shared-lib`. Every tr-shared-lib bump therefore
requires a matching shared-auth-lib release in the same step.

## [0.17.0] - 2026-07-27

### Changed
- `optional_auth` now rejects inactive and suspended accounts (returns `None`,
  matching an unauthenticated caller) and sets `request.state.auth_context`,
  mirroring `require_auth`. Takes a `request: Request` parameter — a signature
  change, but FastAPI injects it, so no call site changes.
- `constants/roles.py` and `AuthContext.has_any_role` docs corrected: both
  system roles are **per-tenant** rows (`auth_roles.tenant_id` is NOT NULL), so
  a role name confers no cross-tenant scope and must never gate tenant scope.
  These comments were the upstream SSOT of the cross-tenant leak being removed
  in the tenant-isolation remediation.
- Internal `tr-shared-lib` pin `v0.42.1` → `v0.43.0`.

### Fixed
- `__version__` was stuck at `0.16.0` while `pyproject.toml` said `0.16.1`,
  failing `test_version_parity`. Both now read `0.17.0`.

## [0.16.0] - 2026-07-26

### Removed (BREAKING)
- `AuthContext.has_role()` — widened role checks via `role_hierarchy`, returning
  True for a role held only through the `parent_role_id` ancestor chain. Every
  caller was a cross-tenant scope gate, the one place inheritance must not
  apply, so it could only ever loosen a boundary it was never meant to touch.
  Use `has_any_role([role])`, the exact check.
- `AuthContext.role_hierarchy` field — existed solely to feed `has_role`.
  Dropped from the frozen wire contract (13 → 12 fields).
- `require_role()` — resolved through `has_role`; had zero callers fleet-wide
  (every service already used `require_any_role`). Use `require_any_role([role])`.

### Migration
- Replace `ctx.has_role(X)` with `ctx.has_any_role([X])` and `require_role(X)`
  with `require_any_role([X])`. On a role graph with no `parent_role_id` links
  the two are equivalent, so this is behaviour-preserving unless role
  inheritance is in use — in which case the old call was granting cross-tenant
  access it should not have.
- **No coordinated rollout needed.** `AuthContext` uses Pydantic's default
  `extra="ignore"`: a producer still sending `role_hierarchy` is tolerated, and
  a consumer on an older lib falls back to the field default. Compatible in
  both directions, in any deploy order.
- Producers may stop populating `role_hierarchy` (tr-crm-core drops its
  recursive `parent_role_id` CTE). The `Role.parent_role_id` column is retained.

## [0.10.0] - 2026-07-23

### Changed (BREAKING)
- `PlatformRole` (9 UPPER members) → `SystemRole` (2 lowercase: `super_admin`,
  `admin`). All non-system roles are per-tenant dynamic data. Removed
  `ADMIN_ROLES`, `AGENT_ROLES`, `ROLE_RANK`; added `SYSTEM_ROLES` frozenset.
- `require_role`/`require_any_role` validate against `SystemRole` (role-name
  gates may reference only the two system roles; feature access is permission-based).
- `DEV_ROLES` default lowercased to `["admin"]`.
- `has_role` (inherited via role_hierarchy) vs `has_any_role` (exact, no
  widening) documented; behavior unchanged. (`has_role` removed in 0.16.0.)

### Migration
- Consumers replace `PlatformRole`→`SystemRole`, `ADMIN_ROLES`→`SYSTEM_ROLES`
  (MANAGER dropped from the admin tier), and re-case any UPPER role literals /
  seeded `Role.name` to lowercase. See tr-api-gateway (P6b) + tr-crm-core (P6c).

## [0.9.2] - 2026-07-22

### Added
- `permissions/cms.py` — `CMS_LANDING_PAGE_PUBLISH` (`cms:landing_page:publish`).
- `lead.LEAD_NOTE_DELETE`, `lead.LEAD_DOCUMENT_DELETE`,
  `lead.LEAD_MINE_POOL_ADMIN_VIEW`; `listing.LISTING_METRICS_READ`.
- All registered in `ALL_PERMISSIONS` + flat-exported. These back the P4
  role-gate→permission migrations in tr-content-platform + tr-lead-management.

## [0.9.1] - 2026-07-22

### Changed
- `permissions.auth` constants renamed to `AUTH_*` (e.g. `USER_CREATE` →
  `AUTH_USER_CREATE`) — string values unchanged (`auth:*`) — and flat-exported
  from `shared_auth_lib.permissions`, so `auth` matches every other domain
  module's naming + export convention. Consumers import
  `from shared_auth_lib.permissions import AUTH_USER_CREATE`.

## [0.9.0] - 2026-07-22

### Added
- `permissions/auth.py` — auth-domain permission strings, feature-prefixed
  `auth:*` (user/role/credential/credential_type/email + system/audit) so every
  prefix is a `Feature`-spine member (D-PERMSCHEME). crm-core `AuthPermission`
  enum values migrate to these in P2.
- Media billing/usage/quota constants (`media:billing:read`, `media:usage:read`,
  `media:quota:read`, `media:quota:manage`); `admin:webhook:replay`.
- `permissions/dld.py` owner constants under the `dld` Feature
  (`dld:owners:read/contact/identity`, previously off-spine `owners:*`).
- `permissions/scraping.py` `PROPERTY_SCRAPING_CACHE_FLUSH`
  (`property:scraping_cache:flush`, previously off-spine `scraping:cache:flush`).
- `permissions/_registry.py` — `PermissionDef` + `ALL_PERMISSIONS` seedable
  registry (name/resource/action/description) + `permission_names()`. crm-core
  seeds the `auth_permissions` catalog from this in P2.

### Changed
- Auth permission strings canonicalised to the `auth:*` Feature prefix. Consumers
  (crm-core enum values, tr-realty-data-hub enforcement) migrate in P2/P4.

## [0.5.0] - 2026-06-13

### Added
- `__version__` attribute on the package (was absent).
- Per-feature permission modules completing P2-2: `permissions/{lead,listing,
  media,hr,finance}.py` (ported verbatim from live service strings).
  `cms.py` is intentionally NOT shipped — CMS has zero live permission strings
  (role-gated). crm-core-local prefixes (credential/email/user/role/system/
  audit/admin) are out of lib scope.
- Hierarchical wildcard permission matching in `AuthContext.has_permission`
  (`lead:*` grants `lead:read`; `a:b:*` grants `a:b:c`; trailing colon prevents
  `lead:*` leaking to `leads:read`). `can()` and `require_permission` inherit it.
  This is the single platform matcher — services delete their local wildcard
  re-implementations.

### Changed (BREAKING)
- `require_role` / `require_any_role` now validate their role arguments against
  `PlatformRole` at dependency-construction time (router registration). A bare
  or unknown role string raises `ValueError` early instead of silently passing.
  Accept `PlatformRole | str`.
- Permission conformance test relaxed: action token may be a compound
  `[a-z_]+` (e.g. `hr:attendance_read`, `media:upload`), reflecting live
  DB-granted strings; the 8 preferred verbs remain the convention for new
  permissions. Wildcards are forbidden inside lib constants.

### Changed
- `AUTH_CONTEXT_REQUEST_TIMEOUT` is now configurable via `AUTH_LIB_AUTH_CONTEXT_REQUEST_TIMEOUT` env var (default 5.0s)
- Added `NullHandler` to package logger (Python library best practice)

### Fixed
- `require_auth` now sets `request.state.auth_context` in the DEV_MODE_BYPASS branch, matching the production code path. Without this, downstream consumers that read `request.state.auth_context` directly (e.g. tenant-session dependencies) returned 401 under dev bypass even though the dep itself resolved successfully.

## [0.4.0] - 2026-06-08

### Added
- `shared_auth_lib.constants.roles`: canonical `PlatformRole` (9 system roles),
  `ADMIN_ROLES`, `AGENT_ROLES`, `ROLE_RANK`. Phantom `TENANT_ADMIN` is excluded.
- `shared_auth_lib.authz`: `can(ctx, permission, resource=None)` — the single
  authorization entry point (anti-corruption seam for future node-centric RBAC)
  — and `require_capability`, a FastAPI dependency mirroring `require_permission`.
- `shared_auth_lib.permissions.task`: pilot per-feature permission module on the
  `{feature}:{action}` scheme, with a conformance test guarding all future modules.
- Regression test freezing the `AuthContext` wire-field set.

Additive. Per-feature permission constant modules are added with each service's
adoption; `permissions/hr.py` prefix migration is owned by people-finance.

## [0.1.0] - 2025-12-25

### Added
- GatewayHMACMiddleware for HMAC-SHA256 signature verification from API gateway
- IdentityExtractionMiddleware for trusted header extraction (X-User-Id, X-Tenant-ID, etc.)
- AuthContextClient for fetching AuthContext from CRM-backend internal API with circuit breaker
- FastAPI dependencies: `require_auth`, `require_role`, `require_permission`, `require_any_role`, `optional_auth`
- AuthContext model with roles, permissions, tenant info, and role hierarchy
- GatewayIdentityHeaders model for pre-lookup header data
- AuthLibSettings configuration with `AUTH_LIB_` prefix (pydantic-settings)
- Custom exceptions: HMACVerificationError, AuthContextNotFoundError, UnauthorizedError
- Full test suite (76 tests)
