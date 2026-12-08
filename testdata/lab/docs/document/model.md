---
id: model
type: document
title: How the feeder project works
fields:
  summary: >-
    Threads, what shaping makes from them, and how a thread's state is read.
---

# How the feeder project works

The feeder project is a camera on a bird feeder and the software that names
what it sees. Its plans live in this corpus.

## A thread

A [thread](../_schema/thread.yaml) is one lasting aim. It links what was
wanted, built, learned and decided toward that aim, and keeps a dated log of
what happened in between. It commits nobody.

## What shaping makes

| Output | Kind | Commits anyone? |
|---|---|---|
| Less ambiguity, not ready to commit | [desire](../_schema/desire.yaml) | No |
| A proposal to commit to | [deliverable](../_schema/deliverable.yaml) | Yes, once it is approved |
| Notes, measurements, sketches | [document](../_schema/document.yaml), [fact](../_schema/fact.yaml) | No |

## A thread's state

Nothing stores it. It is read from the thread's log and from the
deliverables whose own links say they serve it.
