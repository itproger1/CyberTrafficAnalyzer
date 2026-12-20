# AGENTS.md — CYBERTRAFFIC ANALYZER

## 1. Project identity

CyberTraffic Analyzer is a cross-platform Python desktop application for network traffic analysis.

Technology:
- Python 3.11
- PySide6
- SQLite (stdlib)
- Scapy
- pytest
- Ruff
- mypy strict

Supported platforms:
- Windows
- Linux

Architecture:
- Clean Architecture
- Hexagonal Architecture
- Domain / Application / Infrastructure / Presentation / Bootstrap

## 2. Development rules

1. Read the relevant architecture documents before every implementation stage.
2. Follow the approved implementation plan and contracts.
3. Never silently change architectural decisions.
4. Never skip required tests or quality gates.
5. Never claim a check passed unless it was actually executed.
6. Never silently discard data or errors.
7. Preserve backward compatibility unless a change is explicitly approved.
8. Prefer minimal, focused changes over unnecessary rewrites.
9. Do not introduce external dependencies without explicit approval.
10. Do not create EXE files or installers unless explicitly authorized.
11. Do not use Git or execute Git commands.
12. Do not start a subsequent implementation stage without explicit authorization.

## 3. Architecture invariants

- Domain must remain independent of Infrastructure, Presentation and frameworks.
- Application must depend on Domain and declared ports.
- Infrastructure implements Application ports.
- Presentation must not access SQLite directly.
- Bootstrap is responsible for dependency composition.
- No circular imports.
- Respect the project's dependency matrix and architecture whitelist.

## 4. Algorithm Laboratory isolation

Algorithm Laboratory is an independent existing module.

Never:
- rewrite it;
- delete it;
- merge it with Network, Traffic or Security;
- change its algorithms or tests without explicit authorization.

Preserve its existing functionality.

## 5. Pipeline invariants

The approved architecture is:

PacketSourcePort → Q1 → PacketReader / ProcessingWorker → Q2 → SQLiteWriter

- Q1 and Q2 must remain bounded.
- SQLite must have exactly one writer owner.
- Reader owns the packet source lifecycle.
- Worker owns flow aggregation state.
- GUI must never access writer connections.
- Queued or consumed commands are not equivalent to committed data.
- Persistence failures must be explicitly accounted for.
- Shutdown must be deterministic and must not report success after a timeout.
- Do not silently lose frames, flows or commands.

Existing modules in application/pipeline must be reused unless a documented technical reason requires a change.

## 6. Coding standards

- Python type annotations are mandatory.
- mypy strict must pass.
- Ruff must pass.
- Use immutable DTOs where required by contracts.
- Keep I/O out of Domain.
- Use explicit error handling.
- Avoid hidden global state.
- Avoid unnecessary abstractions.
- Keep public interfaces consistent with existing ports and DTOs.

## 7. Testing requirements

Every implementation stage must include appropriate:
- unit tests;
- integration tests;
- regression tests;
- full project test suite;
- coverage verification;
- Ruff check and format check;
- mypy strict;
- architecture audit.

Concurrency tests must be deterministic. Prefer Events and controlled synchronization over arbitrary sleeps.

## 8. Stage authorization

Work only on the stage explicitly authorized by the project owner.

Before implementation:
1. inspect current code;
2. inspect relevant contracts;
3. identify dependencies;
4. identify risks and scope.

After implementation:
1. report changed files;
2. report tests and checks;
3. report known limitations;
4. report deviations from contracts;
5. stop and await approval.

## 9. Current accepted baseline

M10 Steps 0–5 are accepted.

M10 Step 5:
- 1517 full-project tests passed;
- coverage 96.92%;
- Ruff passed;
- mypy strict passed;
- architecture audit: 0 violations, 0 cycles;
- AD-2 whitelist audit: 0 violations.

Next authorized stage must be explicitly provided by the project owner.