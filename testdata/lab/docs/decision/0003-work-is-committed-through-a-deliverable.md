---
id: 0003-work-is-committed-through-a-deliverable
type: decision
title: 0003 - Work is committed through a deliverable
fields:
  statement: >-
    Work on a thread is committed by approving a deliverable: what to build,
    the checks that say it succeeded, what is out of scope and where it
    stops. Desires and documents shape the work without committing anyone.
  decided_on: 2026-11-09
links:
  - { target: decision:0002-a-thread-is-bookkeeping, relation: depends-on }
---

# 0003 - Work is committed through a deliverable

## Context

Kept has a promise for a commitment, but a promise is checked on a cadence
for as long as it stands. Work on the feeder is bounded: it is approved once
and ends.

## Decision

A deliverable follows [its schema](../_schema/deliverable.yaml). It is
approved once, and that approval covers every step up to the stopping point.

## Consequences

- None of a deliverable's checks is written by the worker who builds it.
- Changing what a deliverable binds after approval needs a new deliverable
  that supersedes it, and a new approval.
