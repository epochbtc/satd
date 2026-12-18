# satd release notes

This directory holds the **user-facing release notes** for each satd release —
verbose, explanatory write-ups intended for operators and integrators.

The split is deliberate:

- [`CHANGELOG.md`](../../CHANGELOG.md) (repo root) is the **terse index**: one
  entry per release pointing here, plus a short bullet list of unreleased
  changes. It is the at-a-glance "what shipped, when".
- This directory holds the **detail**: one file per release
  (`<major>.<minor>.<patch>.md`), with the full rationale, behavior contracts,
  upgrade steps, and links to the governing policies.

## Files

| File | Release | Status |
|---|---|---|
| [`0.8.2-pre.md`](0.8.2-pre.md) | 0.8.2 | Pre-release — in progress |
| [`0.8.1.md`](0.8.1.md) | 0.8.1 | Released 2026-12-15 |
| [`0.8.0.md`](0.8.0.md) | 0.8.0 | Released 2026-12-10 |
| [`0.7.3.md`](0.7.3.md) | 0.7.3 | Released 2026-12-09 |
| [`0.7.2.md`](0.7.2.md) | 0.7.2 | Released 2026-11-19 |
| [`0.7.1.md`](0.7.1.md) | 0.7.1 | Released 2026-11-03 |
| [`0.7.0.md`](0.7.0.md) | 0.7.0 | Released 2026-10-30 |
| [`0.6.3.md`](0.6.3.md) | 0.6.3 | Released 2026-10-21 |
| [`0.6.2.md`](0.6.2.md) | 0.6.2 | Released 2026-10-20 |
| [`0.6.1.md`](0.6.1.md) | 0.6.1 | Released 2026-10-15 |
| [`0.6.0.md`](0.6.0.md) | 0.6.0 | Released 2026-10-05 |
| [`0.5.2.md`](0.5.2.md) | 0.5.2 | Released 2026-09-11 |
| [`0.5.1.md`](0.5.1.md) | 0.5.1 | Released 2026-09-04 |
| [`0.5.0.md`](0.5.0.md) | 0.5.0 | Released 2026-08-25 |
| [`0.4.0.md`](0.4.0.md) | 0.4.0 | Released 2026-07-06 |
| [`0.3.2.md`](0.3.2.md) | 0.3.2 | Released 2026-06-24 |
| [`0.3.1.md`](0.3.1.md) | 0.3.1 | Released 2026-06-15 |
| [`0.3.0.md`](0.3.0.md) | 0.3.0 | Released 2026-06-10 |
| [`0.2.1.md`](0.2.1.md) | 0.2.1 | Released 2026-05-29 |
| [`0.2.0.md`](0.2.0.md) | 0.2.0 | Released 2026-05-27 |
| [`0.1.0.md`](0.1.0.md) | 0.1.0 | Released 2026-05-08 (first public release) |

[`TEMPLATE.md`](TEMPLATE.md) is the canonical format. **Copy it for every new
release** so the structure stays consistent.

## Conventions

- One file per release, named for the version. While a version is in
  development its file carries a `-pre` suffix (`0.3.0-pre.md`) to make explicit
  it is not yet released; the suffix is dropped (`0.3.0.md`) when the release is
  tagged.
- Every file opens with a one-paragraph overview and a **Highlights** list,
  then category sections (Consensus, RPC, P2P, Operator, Packaging, …),
  an **Upgrade notes** section for anything breaking or requiring operator
  action, and the standard **About this release** footer that links to the
  license and the governing policies.
- Notes are written for a reader who was *not* following development: explain
  the "why", the default/compat posture, and the operator-visible behavior.
- When a release tags, rename its file to drop the `-pre` suffix
  (`0.3.0-pre.md` → `0.3.0.md`), flip its line in the table above from
  pre-release to "Released YYYY-MM-DD", update the date in the file header, and
  add the dated entry + compare link to `CHANGELOG.md`.
