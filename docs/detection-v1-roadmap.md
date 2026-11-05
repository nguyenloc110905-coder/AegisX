# Detection v1: one delivery objective

Date: 2026-11-03. User direction: improve detection, stay focused, and make every
delivered slice independently verifiable in a real VM. This is a delivery order,
not a claim that all stages are implemented or that malware coverage is broad.

November6 priority update: close exactly the first zero-link slice, then move to human-confirmed
CLI response design as requested. The other detection stages below remain backlog, not blockers
that justify indefinitely postponing that transition. No automatic blocking is approved here.

## Objective and boundaries

An ordinary operator can install AegisX in a supported Linux VM, reproduce named
behaviors, inspect evidence-linked results, and understand benign alternatives,
misses and capture loss. Keep AI and UI removed. Keep existing evidence and 6A
semantics. No automatic blocking based on a new single-signal rule.

## Ordered delivery

1. **Kernel-backed exec detection:** add a narrowly factual zero-link-file rule
   using existing optional v2 provenance. No new collector. Deliver its positive,
   negative, malformed, benign, replay and PostgreSQL cases plus a VM checklist.
2. **Behavior sequences:** separately design exact process-incarnation matching,
   event-time windows, out-of-order/replay behavior, bounded storage and coverage
   degradation for exec/credential evidence. Do not silently generalize the
   existing process/listener strategy or treat UID0 as exploitation.
3. **Persistence:** finish the existing stacked branch against current main;
   installed verifier/lifecycle acceptance and Event-to-rule delivery are gates.
   Do not restart the subsystem or add unrelated hardening loops.
4. **Authentication:** use actual authentication evidence, with timestamp/source
   provenance, thresholds, rotation, duplicates and legitimate-failure cases.
5. **Incident triage:** approve explicit promotion policies for validated behavior
   groups; retain fact/assessment/risk/confidence/disposition separation.
6. **Detection v1 acceptance:** run all named behavior and benign controls, install,
   restart/offline/replay/loss/load scenarios; publish coverage and false positives
   for the measured cases only. Then address packaging and further network/DNS/
   Wi-Fi collection as separate deliverables. A virtual NIC is not RF evidence.

Decision/Policy and guarded response follow independently accepted detection;
response must have exact targets, approvals, audit and recovery. No ransomware,
exploit or destructive sample on the development host.

## Definition of done for every slice

- RED-to-GREEN regression tests and real PostgreSQL ingestion where affected.
- End-user CLI inspection, with evidence IDs and no fabricated verdict.
- VM recipe: prerequisites, benign control, positive fixture, expected results,
  cleanup, known misses. Native unexecuted cases are explicitly pending.
- One focused branch, fresh review, then explicit integration; no bulk merging.
- Update progress and CLI manual. A passing unit test is not native acceptance.

## VM checkpoints

- **Prepare now:** disposable x86_64 Ubuntu 24.04 LTS or Fedora VM, snapshots,
  no personal data, no shared folders/clipboard; isolated test network. Provisioning
  may use temporary NAT; disconnect external access during attack simulation.
  This is a proposed lab profile, not universal distro certification.
- **Baseline installation:** current main can be installed with its documented
  developer prerequisites; it is not a dependency-free standalone package.
- **New-rule trial:** only after its branch passes checks and matching source,
  API, helper and provenance consent are installed in the VM. Do not claim that a
  successful `provenance-status` alone proves capture or end-to-end detection.
- **Native accepted:** only after real fixture Events and Detections are read
  back from that VM; record exact OS/kernel, commit and results.

At the original November3 checkpoint VM access was pending. The later Ubuntu native controls
and their limitations are recorded in [the integration report](validation/2026-11-06-zero-link-integration.md).
This update does not claim new kernel captures on November6.
