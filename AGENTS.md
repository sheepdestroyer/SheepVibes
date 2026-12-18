# SheepVibes — Agent Guidelines & Rules

Host-wide rules live in `~/AGENTS.md` (`E1`–`LOG6`). This file states `SheepVibes`-specific rules.

## Workflow & PR Policy

- **No direct pushes to `main`**: Work on a feature/fix branch (`feat/...` or `fix/...`), open a PR via `gh pr create`, wait for `.github/workflows/run-tests.yml` (`ci-gate`) to pass, and merge via PR / `merge-guard`.
- **Dependency policy**: Never downgrade dependencies, tools, or GitHub Actions based on stale assumptions; verify live versions empirically.
- **Docs & tests**: Add/update tests for every behavioral change and keep `TODO.md` / `CHANGELOG.md` accurate before committing.

## Development & Test Execution

Reference: `.github/workflows/run-tests.yml` (Python **3.15** via `uv`, `COVERAGE_CORE=sysmon`, `docker.io/valkey/valkey:9-alpine`).

- **Local dev pod (`scripts/dev_manager.sh`)**:
  - `scripts/dev_manager.sh up [port] [--prod]` — start App + Valkey pod (`--prod` runs Gunicorn).
  - `scripts/dev_manager.sh down [--clean]` — stop pod (`--clean` wipes state).
- **Dynamic Valkey port**: Tests read `CACHE_VALKEY_PORT` (fallback `CACHE_REDIS_PORT`) so CI/sandbox runners can map Valkey port `6379` dynamically.
- **Running the suites**:
  ```bash
  uv venv .venv --python 3.15
  uv pip install --python .venv/bin/python -r backend/requirements.txt -r backend/requirements-dev.txt
  npm install

  export CACHE_VALKEY_PORT=<valkey_host_port> CACHE_REDIS_PORT=<valkey_host_port> COVERAGE_CORE=sysmon PYTHONPATH=.
  .venv/bin/python -m pytest -c tests/pytest.ini tests/unit -v
  npm test
  E2E_SERVER_PORT=5099 .venv/bin/python -m pytest -c tests/pytest.ini tests/e2e -v --browser chromium
  ```

## Tag & Release Workflow

- Pushing a tag `v*.*` (e.g. `v0.27`) triggers `.github/workflows/release.yml`, publishing `ghcr.io/sheepdestroyer/sheepvibes:<TAG>` and `:latest` and creating the GitHub Release.
- Manual releases can also use `gh release create <tag> --generate-notes` or `workflow_dispatch`.
