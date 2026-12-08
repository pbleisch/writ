---
id: 0001-notes-live-in-a-corpus
type: decision
title: 0001 - The feeder project's notes live in a corpus
fields:
  statement: >-
    The feeder project's threads, deliverables, decisions and documents live
    in docs/ as one file per entry, each kind under a schema in docs/_schema.
    A new kind gets a schema before its first entry.
  decided_on: 2026-11-02
---

# 0001 - The feeder project's notes live in a corpus

## Context

Plans for the feeder camera were spread over a chat log, a notebook and a
few issue comments. Nobody could say which plan had been agreed.

## Decision

Every plan, decision and note is a file under `docs/`, one entry per file, in
the layout kept uses. Five schemas are copied from kept unchanged; thread and
deliverable are written for this project in the same meta-schema.

## Consequences

- An approval is recorded on the ledger, not in the entry, so editing an
  approved entry is visible.
- Kept's canon and promise kinds are left out. Nothing here is checked on a
  cadence.
