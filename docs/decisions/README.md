# Architecture Decision Records (`nomancry`)

This directory stores repo-local Architecture Decision Records (ADRs) for `nomancry-inprod/nomancry`.

## When to Write an ADR (3-Criteria Gate)

Write a new ADR (`ADR-NNN-slug.md`) when a decision meets at least one of these criteria:

1. **Hard to reverse:** Expensive to change later (language semantics, C99 ABI, capability model, package/lockfile format).
2. **Surprising without context:** A future engineer or AI agent would ask why it was built this way.
3. **Real trade-off:** Meaningful competing alternatives were weighed and rejected for concrete reasons.

## Lifecycle

```text
PROPOSED -> ACCEPTED -> (SUPERSEDED by ADR-XXX | DEPRECATED)
```

Never delete historical ADRs. Continue the existing numbering sequence (`ADR-002-...`, `ADR-003-...`).

## Index

- [ADR-001: Zero-Dependency Rust Frontend with Strict ISO C99 Backend](ADR-001-zero-dep-rust-and-c99-backend.md) — **Accepted**
