# M8 UI and Learning Workbench Implementation Plan

## 1. Purpose

This document is the implementation contract for M8. It is written for an agentic coding system that will inspect the repository, implement one independently verifiable slice at a time, and keep each change narrowly scoped.

M8 turns Payment Cryptographic into an interactive AWS Payment Cryptography learning workbench. It must remain a useful AWS-compatible mock server, while adding a UI that explains:

- what each AWS Payment Cryptography operation does;
- which key attributes permit or prevent an operation;
- what request and response are sent over the wire;
- which cryptographic transformations occur;
- which values are sensitive in production;
- how AWS behavior, ANSI concepts, and emulator-specific behavior differ.

The UI is not a production HSM console. It is a test and education tool. It may reveal every sensitive value, including clear key material and intermediate derivation values, but all sensitive values must be masked by default.

## 2. Starting Assumptions

Before starting M8, verify that M0 through M7 are complete and passing.

Assume the backend supports:

- health check and Android foreground service;
- encrypted key storage, aliases, tags, lifecycle, and KCV;
- AWS JSON 1.0 control plane operations;
- encrypt, decrypt, re-encrypt, MAC, PIN, CVV, and DUKPT operations;
- TR-31 version B and D import/export;
- RSA key cryptogram import/export;
- `GetParametersForImport` and `GetParametersForExport` according to the completed M7 scope.

Do not reimplement or redesign M0-M7 cryptography during M8. If a backend defect blocks a UI workflow, isolate the smallest backend correction, add a regression test, and report it separately in the milestone summary.

At the start of every implementation slice:

1. Confirm the repository and current branch.
2. Inspect the current working tree and preserve unrelated changes.
3. State the observable result for the slice.
4. Run the narrowest relevant tests before calling the slice complete.

## 3. Mandatory Product Rules

### 3.1 AWS compatibility boundary

- Existing AWS-compatible endpoints and response bodies must remain compatible.
- UI operations must call the emulator through localhost HTTP instead of directly invoking control-plane or data-plane services.
- Emulator-only inspection APIs must use the `/_emulator` namespace.
- Emulator-only values must never be added to AWS response bodies.
- The UI must label content as `AWS behavior`, `ANSI concept`, or `Emulator behavior` where ambiguity is possible.
- Unsupported functionality must be visible but disabled, with an explanation. Never simulate success for an unsupported operation.

### 3.2 Sensitive data behavior

- Mask every sensitive value by default.
- Allow reveal per field, per screen, and globally for the current process session.
- Reset global reveal state to masked on every application launch.
- Do not persist the UI reveal state.
- Allow copying revealed values.
- Show a production-handling explanation beside each sensitivity category.
- Store raw request, response, and trace payloads encrypted at rest so they remain available for later comparison.
- Do not treat masking as authorization. It is a teaching and presentation control.

### 3.3 Scope control

- Do not add authentication, cloud synchronization, user accounts, IAM simulation, or production hardening.
- Do not add a general plugin system.
- Do not add a large UI architecture framework or dependency injection framework.
- Prefer immutable UI state, `StateFlow`, plain controllers, and small interfaces.
- Do not hardcode long educational text inside Composable functions.
- Keep Android and Desktop behavior aligned through shared UI code.

## 4. Target Module Architecture

Create a new `:ui` Kotlin Multiplatform Compose module.

```text
:shared
  AWS models
  crypto and key storage
  Ktor server
  request observation
  encrypted trace storage
  emulator admin endpoints

:ui
  shared Compose application
  adaptive navigation and design system
  HsmApiClient
  immutable screen state and controllers
  educational catalog
  masking and sensitive-value components

:desktopApp
  desktop window
  desktop runtime bootstrap
  provides localhost base URL and admin token to :ui

:androidApp
  Android Activity
  foreground service controls
  provides localhost base URL and admin token to :ui
```

Do not add Compose dependencies to `:shared`. The shared backend must remain usable without a UI.

### 4.1 UI state pattern

Use plain screen controllers:

```text
ScreenController
  StateFlow<ScreenState>
  suspend actions or intent methods
  explicit close/cancel lifecycle
```

Rules:

- screen state is immutable;
- controllers do not depend on Android `ViewModel`;
- platform hosts own coroutine lifecycle;
- cancellation must propagate normally;
- loading, empty, content, and error states must be explicit;
- navigation uses a small sealed destination model initially;
- do not add a navigation dependency unless the manual back-stack becomes demonstrably inadequate.

### 4.2 Runtime bootstrap

Extract repeated backend construction from Desktop and Android into a small runtime abstraction without hiding platform-specific vault/database creation.

The runtime exposes:

- server start/stop/status;
- local base URL;
- a process-random emulator admin token;
- capability information;
- cleanup on application shutdown.

The admin token is an accidental-access guard, not a production security feature. Emulator admin endpoints must require the token and reject non-loopback callers.

## 5. Emulator Admin API

Add a dedicated Ktor route group under `/_emulator`.

Minimum endpoints:

```text
GET    /_emulator/status
GET    /_emulator/capabilities
GET    /_emulator/requests
GET    /_emulator/requests/{id}
DELETE /_emulator/requests
GET    /_emulator/requests/{id}/trace
GET    /_emulator/keys/{keyIdentifier}/material
POST   /_emulator/keys/import-clear
```

Requirements:

- require `X-Hsm-Admin-Token`;
- accept loopback requests only;
- do not record admin polling endpoints in the normal request log;
- return AWS operations through existing AWS endpoints, not through admin wrappers;
- add a request ID response header to AWS-compatible operations without changing response JSON;
- allow the UI to request a trace through an emulator-only request header plus the admin token;
- associate trace data with the request ID;
- document every admin endpoint as emulator-only.

Suggested trace headers:

```text
X-Hsm-Admin-Token: <process token>
X-Hsm-Trace: true
X-Hsm-Client: ui
```

If trace is not requested, use a no-op collector and avoid unnecessary intermediate allocations.

## 6. Request Observation and Persistence

### 6.1 Database migration

Add a Room entity and DAO for request records. Increment the database version and commit the generated Room schema.

Suggested entity fields:

```text
requestId: String
timestamp: Long
plane: CONTROL | DATA
operation: String
method: String
path: String
amzTarget: String?
statusCode: Int
durationMillis: Long
errorType: String?
clientType: UI | EXTERNAL
keyIdentifiers: String?
wrappedRequestBody: ByteArray?
wrappedResponseBody: ByteArray?
wrappedTrace: ByteArray?
```

Use the existing platform `KeyVault` to encrypt raw bodies and traces at rest. Apply a maximum payload size and record truncation explicitly.

Default retention:

- maximum 500 records;
- delete oldest records after successful insertion when above the limit;
- expose a clear-all action;
- make the limit configurable in emulator settings only after the fixed default works.

### 6.2 Request capture

Capture:

- UI, curl, AWS CLI, and SDK traffic;
- successful and failed requests;
- AWS JSON control-plane target;
- data-plane path operation;
- status, duration, and error type;
- full raw request and response bodies, encrypted at rest;
- trace data when explicitly requested.

Do not capture:

- admin endpoint polling;
- health polling unless the user enables it later;
- authorization header values.

### 6.3 Masked projection

The API returns masked values by default and raw values only when the UI requests reveal mode.

Masking must preserve useful structure:

```json
{
  "PlainText": "<masked: 16 bytes>",
  "EncryptionAttributes": {
    "Symmetric": {
      "Mode": "CBC"
    }
  }
}
```

Include length and an optional SHA-256 fingerprint so users can compare values without revealing them.

## 7. Sensitive Value Model

Define shared UI models rather than passing raw strings directly into generic text components.

```text
Sensitivity
  SECRET_KEY_MATERIAL
  AUTHENTICATION_DATA
  CARDHOLDER_DATA
  PROTECTED_CRYPTOGRAM
  CERTIFICATE_MATERIAL
  NON_SECRET_METADATA

SensitiveValue
  label
  rawValue
  maskedValue
  sensitivity
  byteLength
  fingerprint
  productionExplanation
```

Create reusable components:

- `SensitiveText`;
- `SensitiveHexViewer`;
- `RevealButton`;
- `RevealAllToggle`;
- `SensitivityBadge`;
- `ProductionBoundaryNotice`;
- `CopySensitiveValueButton`.

Behavior:

- reveal one field without revealing all fields;
- reveal all fields on the current screen;
- reveal all fields globally after one session confirmation;
- mask all immediately from the global toolbar;
- copying a masked field copies the masked representation;
- copying a revealed field copies the raw value;
- tests must verify that raw values are absent from masked semantics/text output.

## 8. Crypto Trace Contract

Add an optional `CryptoTraceCollector` to relevant internal crypto/service paths. Default it to a no-op implementation.

Do not change AWS response models.

Trace entries use a structured model:

```text
CryptoTrace
  operation
  steps

CryptoTraceStep
  sequence
  title
  explanation
  inputs: List<SensitiveValueRecord>
  outputs: List<SensitiveValueRecord>
  algorithmReference
  productionVisibility
```

Trace at least the following when technically available:

### AES and TDES

- clear key;
- algorithm and mode;
- IV;
- input blocks;
- padding result;
- output blocks.

### MAC

- clear MAC key;
- message and padded message;
- CMAC subkeys where applicable;
- intermediate/final MAC;
- comparison result for verify.

### PIN

- clear PIN used internally;
- PIN field;
- PAN field;
- XOR result for applicable ISO formats;
- clear PIN block;
- encrypted PIN block;
- recovered PIN during verify/translate.

### CVV

- CVK;
- PAN, expiry, and service code;
- formatted input blocks;
- intermediate cipher results;
- decimalized result.

### DUKPT

- BDK;
- KSN and transaction counter;
- IPEK or AES initial key;
- intermediate derivation registers where useful;
- transaction key;
- purpose variant or AES usage/type;
- final working key.

### TR-31

- transported clear key;
- KBPK;
- KBEK and KBAK;
- rendered header;
- clear padded key data;
- cipher text;
- MAC;
- recovered clear key on import.

### RSA key cryptogram

- imported/exported clear symmetric key;
- wrapping key algorithm;
- OAEP digest and parameters;
- wrapped cryptogram;
- recovered key.

Never log private RSA components unless a later requirement explicitly adds an asymmetric key inspector. Public certificate material may be shown.

## 9. Education Catalog

Keep educational content in structured English resources, not inside screen implementations.

Minimum models:

```text
OperationGuide
KeyUsageGuide
AlgorithmGuide
FieldGuide
ErrorGuide
ConceptArticle
StandardReference
CapabilityDefinition
```

Each `OperationGuide` contains:

- user intent;
- AWS operation name;
- control or data plane;
- required key usages;
- required modes of use;
- input field explanations;
- conceptual crypto flow;
- output interpretation;
- sensitive data notes;
- AWS behavior;
- emulator differences;
- relevant ANSI/AWS references;
- one safe test example.

Catalog completeness must be unit tested. Every supported operation must have a guide.

## 10. Key Compatibility Rules

Create one reusable compatibility service used by key filtering, form validation, and explanations.

Minimum rules:

| Operation | Expected usage/mode |
|---|---|
| EncryptData | D0 + Encrypt, or B0 + DeriveKey for DUKPT |
| DecryptData | D0 + Decrypt, or B0 + DeriveKey for DUKPT |
| ReEncryptData | incoming Decrypt and outgoing Encrypt |
| GenerateMac | matching M1/M3/M6/M7 + Generate, or B0 DUKPT |
| VerifyMac | matching M1/M3/M6/M7 + Verify, or B0 DUKPT |
| PIN encrypt/translate | P0 + Encrypt/Decrypt, or B0 DUKPT |
| IBM 3624 | V1 + Generate/Verify |
| Visa PVV | V2 + Generate/Verify |
| CVV | C0 + Generate/Verify |
| TR-31 wrapping | K0 or K1 + Wrap/Unwrap |
| RSA key cryptogram | completed M7 key usage and mode rules |

Return structured incompatibility reasons. Do not duplicate these conditions in Composables.

## 11. Screen Specifications

### 11.1 Application shell

Desktop:

- permanent navigation rail/sidebar;
- top bar with server status and global mask/reveal control;
- content area supporting master/detail layouts;
- optional explanation panel on wide screens.

Android:

- bottom navigation for primary destinations or compact navigation drawer;
- top app bar with server state and masking action;
- list/detail navigation instead of side-by-side layout on phones;
- foreground service start/stop remains directly accessible.

Primary destinations:

- Overview;
- Keys;
- Operations Lab;
- Key Exchange;
- Request Log;
- Learn;
- Settings.

### 11.2 Overview

Show:

- server health, port, platform, provider, and data directory;
- key counts grouped by algorithm, usage, state, and origin;
- recent requests and recent errors;
- capability matrix;
- quick-start actions;
- guided learning paths.

Required quick starts:

- create an AES data key and encrypt sample data;
- generate and verify a MAC;
- create a DUKPT BDK and compare two counters;
- export and inspect a TR-31 key block.

### 11.3 Key inventory and detail

Inventory fields:

- alias/short ARN;
- algorithm;
- usage;
- modes;
- state;
- enabled;
- exportable;
- origin;
- KCV;
- creation time.

Filters:

- free text;
- algorithm;
- usage;
- state;
- origin;
- exportability;
- alias/tag;
- compatibility with a selected operation.

Detail sections:

- identity;
- immutable cryptographic attributes;
- mutable lifecycle state;
- aliases and tags;
- allowed operations;
- clear key material, masked by default;
- wrapped-at-rest material, masked by default;
- KCV calculation explanation;
- AWS JSON representation.

Lifecycle actions:

- start usage;
- stop usage;
- schedule delete;
- restore;
- manage aliases;
- manage tags.

### 11.4 Create key wizard

Guided mode steps:

1. Select intended purpose.
2. Select algorithm.
3. Review recommended usage and modes.
4. Choose enabled/exportable state.
5. Add alias and tags.
6. Review explanation, AWS JSON, and AWS CLI equivalent.
7. Execute and open the created key.

Advanced mode directly exposes all supported key attributes and provides structured validation feedback.

### 11.5 Clear key import

This is emulator-only and must be visibly separated from AWS import workflows.

Inputs:

- clear key hex value;
- algorithm;
- usage;
- modes;
- exportable/enabled;
- alias/tags.

Preview:

- byte length;
- expected algorithm length;
- TDES parity result;
- calculated KCV;
- envelope-encryption explanation;
- explicit statement that AWS Payment Cryptography does not offer clear-key import.

### 11.6 Operations Lab

Use a consistent workflow:

1. Explain the intent.
2. Select compatible keys.
3. Enter operation fields.
4. Validate hex, size, block alignment, and key compatibility.
5. Preview AWS JSON and CLI.
6. Execute through localhost HTTP.
7. Display response and request ID.
8. Display technical trace with masking controls.
9. Link to related request-log entry and learning article.

Operation groups:

- Encrypt, Decrypt, ReEncrypt;
- GenerateMac, VerifyMac;
- GeneratePinData, VerifyPinData, TranslatePinData;
- GenerateCardValidationData, VerifyCardValidationData;
- TDES and AES DUKPT variants.

Provide a reusable hex inspector with:

- validation;
- byte count;
- ASCII preview;
- AES/TDES block boundaries;
- IV requirements;
- padding explanation;
- masked/revealed display.

### 11.7 PIN visualizer

Show nibble-level layouts for ISO formats 0, 1, 3, and 4.

Allow reveal of:

- clear PIN;
- PIN field;
- PAN field;
- clear PIN block;
- encrypted PIN block.

The translation view must emphasize that production callers receive a newly encrypted PIN block without receiving clear PIN data.

### 11.8 DUKPT visualizer

Show:

```text
BDK
 -> IPEK / AES Initial Key
 -> KSN transaction counter
 -> purpose-specific transaction key
 -> data, MAC, or PIN operation
```

Allow side-by-side comparison of two counters. Expose all derived values through default-masked trace fields. Clearly distinguish TDES KSN and AES KSN layouts.

### 11.9 Key Exchange

TR-31 export wizard:

1. Select exportable target key.
2. Select compatible K0/K1 wrapping key.
3. Preview header and version selection.
4. Execute export.
5. Inspect key block fields and trace.

TR-31 import wizard:

1. Paste key block.
2. Parse public header before unwrap.
3. Select wrapping key.
4. Validate version/algorithm compatibility.
5. Execute import.
6. Compare recovered key, attributes, and KCV.

Key block inspector fields:

- version;
- total length;
- usage;
- algorithm;
- mode of use;
- key version;
- exportability;
- optional blocks;
- encrypted key data;
- MAC.

Add equivalent completed-M7 RSA key cryptogram workflows, including certificate/token parameters, OAEP selection, wrapped cryptogram, and recovered-key comparison.

### 11.10 Request Log

List features:

- live polling;
- control/data plane filter;
- operation filter;
- status filter;
- UI/external client filter;
- text search;
- clear-all action;
- success/error visual distinction not based on color alone.

Detail features:

- timestamp and duration;
- HTTP method/path/status;
- `X-Amz-Target`;
- request headers excluding authorization values;
- request and response JSON;
- masked/revealed values;
- AWS CLI equivalent;
- error explanation;
- related keys;
- technical trace;
- `Open in Operations Lab` action that prefills but does not automatically replay.

### 11.11 Learn

Initial guided labs:

- From CreateKey to EncryptData;
- Why key usage and mode restrictions matter;
- Generate and verify a MAC;
- PIN translation without caller-visible clear PIN;
- CVV1 versus CVV2;
- One BDK, many DUKPT transaction keys;
- TR-31 version B versus version D;
- RSA-wrapped key import/export;
- KCV versus MAC versus digital signature.

Add a glossary and standards map linking concepts to:

- AWS Payment Cryptography documentation;
- ANSI X9.143 / TR-31;
- ANSI X9.24-1 and X9.24-3;
- TR-34 where relevant;
- the emulator implementation status.

## 12. Milestone Slices

Each slice must compile, pass tests, and be independently demonstrable.

### M8.0 - Shared UI foundation

Implement:

- `:ui` module and dependencies;
- application shell and destinations;
- basic design tokens/components;
- `HsmApiClient`;
- runtime bootstrap cleanup;
- status and capability admin APIs;
- shared Overview screen;
- Desktop and Android hosts.

Verify:

- Desktop and Android render the same Overview content;
- Android can start/stop the foreground service;
- UI reads health and capabilities through HTTP;
- no backend behavior changes.

### M8.1 - Request observation and sensitive-value foundation

Implement:

- Room migration and request DAO;
- encrypted request/response storage;
- request observer;
- request admin APIs;
- masking model/components;
- Request Log list/detail;
- clear-all and retention;
- global and per-field reveal.

Verify:

- UI, curl, AWS CLI-style, success, and error requests appear;
- restart preserves encrypted records;
- masked output does not contain raw test secrets;
- reveal returns exact original values;
- admin polling does not recursively create logs.

### M8.2 - Key management and clear-key inspection

Implement:

- key inventory, filters, and detail;
- lifecycle actions;
- alias and tag management;
- guided and advanced CreateKey;
- clear-key reveal;
- emulator-only clear-key import;
- KCV and envelope-encryption explanations;
- AWS JSON and CLI previews.

Verify:

- full key lifecycle through UI;
- aliases and tags round trip;
- imported clear key matches expected KCV and reveal value;
- UI-created keys work from external API calls;
- incompatible combinations are explained before submission.

### M8.3 - Data and MAC Operations Lab

Implement:

- compatibility service;
- hex inspector;
- Encrypt/Decrypt/ReEncrypt workflows;
- GenerateMac/VerifyMac workflows;
- AWS request/response presentation;
- initial crypto trace support.

Verify:

- AES and TDES known-answer or round-trip flows;
- re-encryption across two keys;
- MAC success and verification failure;
- exact raw/intermediate values can be revealed;
- each execution links to its request log.

### M8.4 - PIN, CVV, and DUKPT learning labs

Implement:

- PIN workflows and ISO block visualizer;
- IBM 3624 and Visa PVV explanations;
- CVV1/CVV2 workflows;
- TDES/AES DUKPT visualizer;
- side-by-side KSN counter comparison;
- complete relevant trace instrumentation.

Verify:

- ISO 0/1/3/4 workflows;
- IBM 3624 and PVV round trips;
- CVV generate/verify;
- TDES/AES DUKPT data, MAC, and PIN flows;
- trace values match existing known-answer tests;
- all sensitive values are initially masked.

### M8.5 - Key Exchange workbench

Implement:

- TR-31 import/export wizards;
- key block inspector;
- version B/D comparison;
- TR-31 trace;
- M7 RSA parameter and key-cryptogram workflows;
- RSA trace and result comparison.

Verify:

- AES KBPK produces version D;
- TDES KBPK produces version B;
- import/export preserves key material and attributes;
- tampered key blocks show understandable errors;
- RSA OAEP import/export matches M7 tests;
- clear transported/recovered keys can be compared when revealed.

### M8.6 - Learning center and catalog completion

Implement:

- guided labs;
- glossary;
- standards map;
- contextual links from all screens;
- error guide;
- AWS/ANSI/emulator badges;
- catalog completeness checks.

Verify every supported operation has:

- purpose;
- required key attributes;
- wire request;
- conceptual flow;
- technical trace where applicable;
- output explanation;
- sensitive-data explanation;
- production visibility explanation;
- AWS/emulator difference;
- reference.

### M8.7 - Adaptive UI, accessibility, and polish

Implement:

- desktop, tablet, and phone adaptive layouts;
- keyboard navigation;
- screen-reader semantics;
- focus handling;
- loading, empty, and error states;
- large-log performance;
- consistent copy feedback;
- README usage documentation and screenshots.

Verify at:

- 1280 px desktop width;
- 600 px tablet width;
- 360 px phone width;
- keyboard-only navigation;
- screen-reader semantics inspection;
- 500-record request log.

## 13. Testing Strategy

### 13.1 Unit tests

Cover:

- key compatibility rules;
- form validation;
- hex parsing and block alignment;
- masked and revealed value formatting;
- fingerprints;
- AWS CLI generation;
- capability mapping;
- education catalog completeness;
- trace ordering and sensitivity classification.

### 13.2 Server tests

Cover:

- request capture on success and failure;
- operation and plane detection;
- request IDs;
- encrypted persistence;
- masked and revealed admin responses;
- retention and clear-all;
- loopback/admin-token checks;
- trace requested/not requested;
- admin endpoint recursion prevention;
- clear-key import/reveal.

### 13.3 UI/controller tests

Cover:

- Overview status/capabilities;
- CreateKey guided flow;
- key filters/detail/lifecycle;
- alias and tag workflows;
- sensitive reveal controls;
- Operations Lab happy and error paths;
- request detail and prefill action;
- TR-31 and RSA wizards;
- unsupported capability presentation;
- navigation and adaptive state.

### 13.4 Required verification commands

Use the actual task names discovered from Gradle. At minimum run equivalents of:

```sh
./gradlew :shared:desktopTest
./gradlew :ui:desktopTest
./gradlew :desktopApp:compileKotlin
./gradlew :androidApp:assembleDebug
```

For changes to cryptographic trace instrumentation, force a real test execution rather than relying only on `UP-TO-DATE` results.

## 14. Accessibility and Presentation Rules

- Do not use color as the only state indicator.
- Every icon-only action needs a content description and tooltip where available.
- Sensitive reveal state must be announced semantically.
- Preserve selectable monospace text for JSON, hex, ARN, KCV, and traces.
- Support keyboard copy, navigation, and dialog dismissal on Desktop.
- Keep explanations concise in context and link to deeper Learn content.
- Use test data in built-in examples and label it as test data.
- Do not imply that software-emulator visibility exists in production AWS Payment Cryptography.

## 15. Definition of Done for M8

M8 is complete only when:

- Desktop and Android share the main UI implementation;
- key management, request logs, operation labs, and key exchange are usable end to end;
- all supported AWS operations are represented or linked from the UI;
- every operation explains intent, key requirements, wire protocol, and cryptographic flow;
- all sensitive inputs, keys, and intermediate values are masked by default and revealable on demand;
- revealed values match existing known-answer tests where vectors exist;
- raw logs and traces are encrypted at rest;
- AWS-compatible response bodies remain unchanged;
- emulator-only behavior is clearly labeled;
- M0-M7 regression tests pass;
- UI/controller/server tests for M8 pass;
- Desktop compilation and Android debug assembly pass;
- documentation describes how to run and use the learning workbench.

## 16. Agent Handoff Format

At the end of each M8 slice, report:

```text
Assumption:
Changed:
Verified:
Remaining risk:
Next slice:
```

Keep commits limited to the current slice. Before committing, summarize the exact files and observable behavior. Do not combine unrelated cleanup, formatting, dependency upgrades, or M0-M7 refactors with an M8 slice.
