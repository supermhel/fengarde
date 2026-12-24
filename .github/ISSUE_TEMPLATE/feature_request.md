---
name: Feature request
about: Suggest a new capability or improvement for FENGARDE
title: "[feature] "
labels: enhancement
assignees: ''
---

<!--
Scope check so this gets triaged correctly: the pipeline, every parser, every
detection rule, AI triage, multi-tenancy, RBAC, webhooks, the plugin
interface, and the report/NIS2 generator are all real, shipped, in-scope
subsystems today, not future milestones -- see CONTRIBUTING.md and the
capability table in docs/guides/capabilities.md (or SSOT.md for the full authoritative status).
AI triage is an optional helper: it runs, but its quality is not proven (all four models measured miss the bar).
For a NEW LOG SOURCE, use the "Parser request" template instead.
-->

## Problem / motivation

What are you trying to do, and what's getting in the way?

## Proposed solution

What you'd like FENGARDE to do.

## What area does this touch?

- [ ] Pipeline / parser / rule quality
- [ ] Dashboard / DX / infra
- [ ] A currently-deferred parser (SNMP, NetFlow, custom JSON, proxy/web-gateway, S7/PROFINET — see the Not done table in docs/guides/capabilities.md)
- [ ] Not sure — happy for maintainers to triage

## Alternatives considered

<!-- Other approaches you thought about, if any. -->

## Additional context

<!-- Links, references, screenshots, related issues. -->
