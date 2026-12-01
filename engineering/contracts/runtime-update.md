<!-- SPDX-License-Identifier: MIT -->

# Application update preparation

The provider owns interpretation of controller sessions, generations, activation
ancestry, route journals, deployment recovery and provider service state.
Applications own provider selection, their configuration and application
provenance. The [provider lifecycle facade](provider-lifecycle.md) owns provider
installation receipts and package/source migration; its public client receipt
identifies the invoking application separately from provider ownership. An application must not reconstruct provider recovery decisions.

## Public interface

`runtime_provider.py capabilities` advertises
the runtime update contract. `update-plan` is read-only and returns the next
bounded step toward removal of the runtime deployment. `update-execute` accepts
only its reviewed SHA-256. Both accept `--source-commit` and optional paired
`--binding-sha256` / `--artifact-set-sha256` from application installation
provenance. `--deployment-sha256` binds interrupted inverse deployment recovery.

The public envelope contains the contract/version, operation, installation
identity, plan digest, status and postconditions. The plan payload is opaque
to applications: its contents are provider-private evidence. Execution
reconstructs it under application mutation exclusion and rejects drift before
effects. Existing primitives retain their deployment/controller locks and
revalidation. Each effect has its own reviewed step; failed execution is never
automatically retried. A new plan observes the completed or interrupted state.
An interrupted inverse may already have removed the installed binding and its
helpers. Recovery uses the digest-bound retained inverse and verifies that the
activation and dependent route journals are absent before resuming file
restoration. A remaining or changed journal is a refusal; missing removed
prerequisites never justify reconstructing or discarding journal ownership.

For current-provider preparation and supported previous-kernel removal, the first plan binds the installed WsprryPi companion’s current backend, saved route, configuration identity and disabled transmit setting together with the service state and administrator mask. Execution rechecks the plan under mutation exclusion. Before the first disruptive effect it persists the approved capture in the root-owned mode-0600 file `/var/lib/rp1-gpclk-dkms/update-application.json`. Its digest, boot ID, update request, deployment digest, companion hash and service fragment identify the transaction. This file survives inverse removal of the provider scripts and runtime directory. The original deployment digest continues to authorize restoration of the owned file inventory.

A supported backend selected between installations can be preserved. A later plan for the same update uses the original update capture. A change to the reviewed companion intent or administrator mask blocks restoration. A service stopped behind an owned inhibitor requires attributable pre-inhibition evidence unless the recovered v1.1.1 installation satisfies the rule below. The failure diagnostic includes the underlying reason and identifies a stopped and still-inhibited service when both observations are available.

An exact published v1.1.1 predecessor on the running kernel can already have completed route and activation recovery before an update checkpoint exists. The incoming provider requires the owned inhibitor, an inactive runtime, a stopped service, a disabled transmit setting, the exact inverse deployment, and a complete same-boot activation, manager, route, and application recovery chain. The manager’s completed recovery must agree with the prior application record, controller session, and generation. No idle override or pending inverse may remain at admission. The provider records the current stopped observation, a keep-stopped disposition, and the digests of the four journals before retiring any evidence. Earlier service-running intent is unknown. Recovery releases the provider inhibitor and keeps the old service stopped. A persistent or runtime administrator mask remains effective. WsprryPi owns the subsequent start of the newly installed service and reconciliation of its saved route.

A new invocation can finish retirement when the remaining journals form an exact suffix of the recorded retirement order. After inverse publication, it checks the restored bytes before completing service and directory cleanup. Unattributable inhibition, changed evidence, and partial initial chains are refused. Retain the installer log and protected provider records for maintainer review when preparation reports a conflict.

Successful preparation removes the exact runtime deployment and verifies that a previously active service restarted with transmission disabled. A previously stopped service stays stopped and an administrator mask remains in place. After restoration, a retry can finish bounded directory cleanup without replaying route or service effects. The provider retires the update record after verifying the service outcome and runtime absence. DKMS package or source rollback remains the predecessor's lifecycle operation. The application may replace its files only after `prepared` with verified runtime absence. It subsequently deploys and activates the new provider through the existing public facade.

The standalone bundle includes the manager used by update execution and the complete
local import dependencies of every bootstrap helper, including imports inside
functions. Each helper is byte-identical to its digest-bound deployment payload;
predeployment validation must not rely on an installed helper or source checkout.

On a Debian-package installation, inverse deployment restores the passive
package-owned route-manager unit fragments. The inactive firmware overlays
remain package data throughout. Runtime absence permits only these attributable
package files after complete payload verification against the root-owned dpkg
inventory and the exact installed package version. Missing, changed, foreign,
or additional files remain refusals. The shared library directory is retained
only when its remaining descendants are exactly the two verified package
overlays and their directory. Preparation does not remove the package, its
DKMS instance, or its inactive overlays. Source-development has no such package
baseline. The bundle includes the checksummed package-inventory helper needed
to verify this distinction even during inverse deployment.

An interrupted first deployment can leave only the private runtime directory and an empty deployment lock before a journal is written. During an owned package update, the installer can retire that directory after verifying the complete passive predecessor package, inactive services, unchanged ownership receipt, and exclusive access to the exact lock inode. It also accepts the empty directory left by interruption after lock removal. Runtime journals remain subject to their owning recovery protocol.

## Response contract

All successful responses identify the current integer `schemaVersion`,
the runtime update `contract`, and the requested `operation`.

- `capabilities` lists `update-plan`, `update-execute`, and
  `installation-status`; it performs no host observations or effects.
- `update-plan` and `update-execute` echo `identity` with `sourceCommit`,
  `bindingSha256`, `artifactSetSha256`, and `deploymentPlanSha256`. Unprovided
  optional digests are JSON null. The source is the installed predecessor's
  40-character lowercase hexadecimal commit, not the candidate's commit.
- `status` is `planned` or `prepared`. `postconditions.runtimeAbsent` is true
  only for `prepared`; `postconditions.transmissionAuthorized` is always false.
- `update-plan` includes `plan` and `planSha256`, the SHA-256 of UTF-8 JSON
  with sorted keys and compact separators. Consumers may verify the hash but
  must not branch on private payload fields. `update-execute` echoes the
  approved digest and returns newly observed status and postconditions. When execution completes the recovered v1.1.1 case, its additive `applicationOutcome` field reports `kept-stopped` or `administrator-masked`.
- `installation-status` returns `status: neutral_ready` and a `receipt` with
  the readiness contract, binding/artifact/source/product/kernel/compatibility
  identities, deployment and activation digests, original activation request
  and controller session, `controllerGeneration: 0`, `state: neutral_ready`,
  `route: null`, and `output: disabled`. Generation zero describes the original
  installation, not a later live controller. The provider validates later
  generations independently.

Consumers must reject missing required fields, unknown contracts/versions,
identity or digest mismatch, contradictory postconditions, and nonzero exit
status. Additional envelope fields are additive. Only the two postcondition
booleans above are defined by the current contract. A failure does not authorize a retry or
prove absence. Current CLI failures use the readiness diagnostic envelope
and a nonzero status; they are never successful update responses.

## Prepare an update or uninstall

Run from the exact reviewed installed provider, or the explicitly supported
predecessor adapter described below, in an authorized administrator window.
First disable transmission, establish current idle/cleanup state and retain the
installation provenance. `INSTALLED_SOURCE_COMMIT` names the **installed
predecessor**, not the selected replacement's HEAD.
Keep a complete verified bootstrap bundle outside the installation being removed:
inverse deployment can remove the installed facade and imports, including after
an interruption. When the supported source adapter is needed, invoke its
reviewed entry point and complete import closure instead of replacing an installed
script or borrowing arbitrary helpers from another version.

```sh
python3 /usr/lib/rp1-gpclk-dkms/runtime_provider.py update-plan \
  --source-commit INSTALLED_SOURCE_COMMIT
```

Supply the paired `--binding-sha256` and `--artifact-set-sha256` from the owning
application record when available, and retain them unchanged on execution.
When the installation receipt supplies `--deployment-sha256`, retain it on every call. An interrupted inverse requires that exact identity from the request or from the provider’s durable checkpoint for the same original request.
Validate the public contract, identity, booleans and complete plan digest. If
`status` is `planned`, review that one bounded step before executing:

```sh
python3 /usr/lib/rp1-gpclk-dkms/runtime_provider.py update-execute \
  --source-commit INSTALLED_SOURCE_COMMIT --plan-sha256 REVIEWED_UPDATE_SHA256
```

Repeat the same identity options used for planning. There is no additional
`--execute` flag on this facade verb: the unchanged approved digest is required.
Check its exit status and response. After a successful step that remains
`planned`, obtain and review a **new** `update-plan`; do not reuse the old digest
or implement an automatic retry loop. A failure stops preparation and preserves
the error and recovery inputs.

Only `prepared` with `runtimeAbsent=true` and
`transmissionAuthorized=false` permits the owning installer to proceed with its
next separately controlled file/package operation. This is runtime absence,
not package absence or a promise that WsprryPi remains stopped. Preserve the
predecessor package/source recovery inputs until the new managed installation
has passed its own checks.

## Compatibility and recovery

Use the installed provider when it supports this contract. Otherwise an exact,
reviewed provider source may supply the adapter. The adapter explicitly supports
the current binding and readiness protocol, validates its complete installed
artifact inventory and identities, and uses existing provider-owned lifecycle
primitives. Unknown binding versions, changed artifacts, foreign state, unsafe
output or unproven recovery are refused before mutation.

The selected source must advertise the contract during source resolution,
before package/application mutation, even when no provider is installed. An
older installed provider may be migrated by the selected compatible source;
this does not make older sources or release packages implement the new API.
During an upgrade, the exact reviewed incoming source supplies the recovery
adapter even when the installed predecessor advertises the same interface.
A refused incoming adapter is not retried through the predecessor. Historical
ownership receipts remain readable across kernel changes; they do not establish
current-kernel readiness. The provider still validates the full retained
installation before removal.

The same interface applies to uninstall preparation. Application ownership
records remain application-owned. No provider API reads or rewrites WsprryPi's
INI or its installation record directly; existing application companion calls
continue to own idle/service integration policy.

## Removal after a kernel upgrade

Update preparation can retire a deployment bound to a previous kernel without
loading its modules. The v1.0.1 adapter explicitly supports the published v1.0.0 source identity.
For the published v1.1.1 source, the incoming v1.1.2 provider captures update-time intent and carries out recovery itself. Same-kernel v1.0.0 recovery delegates to its authenticated installed helper under its own lock. Previous-kernel removal uses the incoming adapter. Package-baseline verification authenticates the outgoing package
receipt and complete dpkg payload. Normal activation, readiness, and route selection still
require the running kernel to match the binding. Removal verifies the retained
inverse deployment, the bound installed files and application companion, and
module hashes and resolution under the **bound kernel** using `modinfo -k`.
The old kernel's installed module files and metadata must remain available.
Missing or changed recovery inputs are refused.

Both RP1 modules, their endpoints, the runtime socket, and the route-manager
services must be inactive. The application companion must confirm transmission
is disabled. Exact completed prior-boot activation evidence is retired as its
own digest-bound step; dependent journals must be attributable and terminal.
A subsequent plan permits only the inverse filesystem deployment. Interrupted
inverse removal retains its normal before/after ownership checks and exact
deployment identity. No step activates a route, enables output, changes boot
configuration, or substitutes modules from the running kernel.

## Acceptance boundary

Offline coverage must include initial neutral, GPIO4/20 selected and idle,
completed removal at later generations, stopped/masked service intent,
interrupted recovery/removal, post-reboot retirement, retries, stale plans,
concurrency, unknown contracts, foreign artifacts, unsafe endpoints and output.
Provider fixtures exercise the real classifier and lifecycle planners; consumer
tests verify the public envelope and delegation without interpreting private
plan contents. Offline tests do not qualify live installation, GPIO or RF.

The restricted `tests/kernel_upgrade_recovery_linux.py` integration harness
installs the published v1.0.0 package, adds a second kernel's headers and native
DKMS build, and exercises the incoming provider's normal recovery and package
upgrade with exact prior-boot runtime evidence. It verifies an identical repeat
and preserves disabled transmission. Kernel boot identity and systemd are fixture
boundaries; package management, module builds, artifact verification, journals,
and inverse filesystem deployment execute without hardware capabilities.
