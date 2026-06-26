# STRIDE + Abuse Cases — Threat Analysis

> This analysis uses the standard **STRIDE** methodology (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) extended with **Abuse Cases** (business logic abuse, workflow manipulation, feature misuse). The "A" column in tables below represents Abuse — a supplementary category covering threats where legitimate features are misused for unintended purposes. This is distinct from Elevation of Privilege (E), which covers authorization bypass.

## Exploitability Tiers

Threats are classified into three exploitability tiers based on the prerequisites an attacker needs:

| Tier | Label | Prerequisites | Assignment Rule |
|------|-------|---------------|----------------|
| **Tier 1** | Direct Exposure | `None` | Exploitable by unauthenticated external attacker with NO prior access. The prerequisite field MUST say `None`. |
| **Tier 2** | Conditional Risk | Single prerequisite: `Authenticated User`, `Privileged User`, `Internal Network`, or single `{Boundary} Access` | Requires exactly ONE form of access. The prerequisite field has ONE item. |
| **Tier 3** | Defense-in-Depth | `Host/OS Access`, `Admin Credentials`, `{Component} Compromise`, `Physical Access`, or MULTIPLE prerequisites joined with `+` | Requires significant prior breach, infrastructure access, or multiple combined prerequisites. |

## Summary

| Component | Link | S | T | R | I | D | E | A | Total | T1 | T2 | T3 | Risk |
|-----------|------|---|---|---|---|---|---|---|-------|----|----|----|------|
| SamlService | [Link](#samlservice) | 1 | 1 | 1 | 1 | 1 | 2 | 1 | 8 | 2 | 4 | 2 | High |
| SamlProtocolUtils | [Link](#samlprotocolutils) | 0 | 1 | 0 | 0 | 1 | 1 | 1 | 4 | 0 | 2 | 2 | Medium |
| AuthnContextClassRefMapper | [Link](#authncontextclassrefmapper) | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 3 | 0 | 2 | 1 | Medium |
| AcrStore | [Link](#acrstore) | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 3 | 0 | 0 | 3 | Low |
| AcrUtils | [Link](#acrutils) | 0 | 1 | 0 | 0 | 0 | 1 | 1 | 3 | 0 | 1 | 2 | Medium |
| LoAUtil | [Link](#loautil) | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 1 | Low |
| AuthenticationSession | [Link](#authenticationsession) | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 3 | 0 | 0 | 3 | Low |
| RealmConfig | [Link](#realmconfig) | 0 | 1 | 0 | 0 | 0 | 1 | 1 | 3 | 0 | 2 | 1 | Medium |
| **Totals** | | **1** | **7** | **1** | **4** | **2** | **9** | **4** | **28** | **2** | **11** | **15** | |

---

## SamlService

**Trust Boundary:** Keycloak Server
**Role:** SAML protocol endpoint processing AuthnRequests with RequestedAuthnContext and enforcing step-up LoA
**Data Flows:** DF01, DF02, DF03, DF04, DF05, DF06
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T01.D | Denial of Service | An unauthenticated attacker sends malformed SAML AuthnRequests with invalid RequestedAuthnContext elements causing repeated LoA validation processing and error response generation | None | DF01 | Keycloak's general rate limiting and brute force protection limit request volume; invalid requests are rejected early in SamlProtocolUtils.getSelectedLoA | Mitigated |
| T01.E | Elevation of Privilege | When a SAML client has signature verification disabled (`saml.client.signature=false`), an attacker can intercept the SP's AuthnRequest via the user's browser and modify or remove the RequestedAuthnContext, downgrading the required LoA to bypass step-up enforcement | None | DF01 | SAML client should have signature verification enabled; however this is a per-client configuration that can be disabled | Open |

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T01.S | Spoofing | A compromised or malicious SP sends a signed AuthnRequest with a low-level AuthnContextClassRef to bypass step-up requirements for its users | Authenticated User | DF01 | The SP is a registered client with configured ACR-LoA mapping; minimum ACR enforcement prevents below-minimum requests | Open |
| T01.T | Tampering | An attacker with access to the user's browser session modifies the SAML AuthnRequest relay state or binding to alter the authentication flow behavior | Authenticated User | DF01, DF02 | SAML request signatures (when enabled) prevent tampering; relay state is validated | Mitigated |
| T01.R | Repudiation | Step-up authentication events (LoA enforcement, level achieved, comparison type used) are logged only at TRACE/DEBUG level, making it difficult to audit step-up authentication decisions in production | Authenticated User | DF01, DF02 | No structured audit events for step-up SAML decisions; existing Keycloak event system logs login events but not LoA-specific details | Open |
| T01.I | Information Disclosure | Error responses for invalid RequestedAuthnContext include SAML status codes that reveal whether specific AuthnContextClassRef URIs are configured, allowing enumeration of supported LoA levels | Authenticated User | DF01 | Error responses use standard SAML status codes (Responder/NoAuthnContext); the specific invalid ClassRef is not echoed back | Mitigated |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T01.E2 | Elevation of Privilege | An attacker who can modify Keycloak's runtime feature flags could disable STEP_UP_AUTHENTICATION_SAML, causing all step-up enforcement to be silently bypassed | Host/OS Access | DF01 | Feature flags are set at startup and cannot be changed at runtime without restart | Mitigated |
| T01.A | Abuse | An SP repeatedly sends AuthnRequests alternating between different LoA levels to exploit maxAge=0 configurations, forcing users to re-authenticate at each LoA level on every request, degrading user experience | Host/OS Access | DF01, DF02 | The maxAge configuration per LoA level controls how long an achieved level remains valid; setting maxAge=0 is an intentional admin choice | Open |

#### Categories Not Applicable

*All 7 STRIDE-A categories are covered above.*

---

## SamlProtocolUtils

**Trust Boundary:** Keycloak Server
**Role:** Validates and selects LoA from RequestedAuthnContext based on comparison type (EXACT, MINIMUM, MAXIMUM, BETTER)
**Data Flows:** DF03
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. SamlProtocolUtils is an internal library with no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T02.T | Tampering | The first-match selection semantics (`findFirst()`) in `getSelectedLoA` means the order of AuthnContextClassRef elements in the request determines which LoA is selected. A malicious SP could order ClassRefs to prioritize a lower LoA level | Authenticated User | DF03 | This is SAML-spec compliant behavior; minimum ACR enforcement provides a floor | Open |
| T02.E | Elevation of Privilege | The `checkLoABetter` comparison returns the next level above the requested one. If the LoA gap between levels is large, an attacker requesting a low level with BETTER comparison could skip intermediate authentication controls | Authenticated User | DF03 | The authentication flow enforces the actual LoA level regardless of how it was selected; the flow controls what authentication is required | Mitigated |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T02.D | Denial of Service | A large number of AuthnContextClassRef elements in a single RequestedAuthnContext could cause excessive iteration in the stream processing of `getSelectedLoA` | Host/OS Access | DF03 | The stream uses `findFirst()` which short-circuits on match; SAML request size is limited by the maxInflatingSize configuration | Mitigated |
| T02.A | Abuse | The default comparison type when none is specified is EXACT (per SAML spec), which may not match SP expectations. An SP expecting MINIMUM behavior would get unexpected authentication failures | Host/OS Access | DF03 | This is SAML specification compliant behavior; SPs should explicitly specify the comparison type | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Internal library — no external identity claims to spoof |
| Repudiation | No independent actions that need audit trail |
| Information Disclosure | No sensitive data exposed — only validates input against configured map |

---

## AuthnContextClassRefMapper

**Trust Boundary:** Keycloak Server
**Role:** Protocol mapper that adds AuthnContextClassRef to SAML response assertions based on achieved LoA
**Data Flows:** DF06, DF07, DF08
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. AuthnContextClassRefMapper is an internal library with no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T03.T | Tampering | When the achieved LoA does not match the requested ACR value's mapped level (misconfiguration), the mapper silently sets acrValue to null and omits AuthnContextClassRef from the response. The SP receives a successful SAML response without the ClassRef it requested, potentially accepting authentication at a lower LoA | Privileged User | DF06 | The mapper logs a warning (`warnf`) but continues with null; the SP SHOULD verify AuthnContextClassRef in responses per SAML spec | Open |
| T03.I | Information Disclosure | The mapper's TRACE-level logging includes the current LoA level and requested ACR value, which could expose authentication configuration details if trace logging is enabled in production | Privileged User | DF06, DF07 | TRACE logging is disabled by default in production; log access requires admin credentials | Mitigated |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T03.E | Elevation of Privilege | Invalid URI syntax in ACR-to-LoA map values (e.g., non-URI ACR names copied from OIDC config) causes `createUri()` to silently return null, resulting in SAML responses without AuthnContextClassRef. An SP that does not verify the ClassRef would accept any LoA level | Admin Credentials | DF06, DF08 | Admin must configure valid SAML-compliant URIs in the ACR-to-LoA map; the mapper logs a warning for invalid URIs | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Response mapper — does not process identity claims |
| Repudiation | Response transformation is part of the SAML response signed by Keycloak |
| Denial of Service | Lightweight string-to-URI conversion with no amplification vector |
| Abuse | No business logic that can be misused independently |

---

## AcrStore

**Trust Boundary:** Keycloak Server
**Role:** CRUD for step-up authentication state in authentication sessions
**Data Flows:** DF04, DF09
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. AcrStore is an internal library with no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

*No Tier 2 threats identified.*

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T04.T | Tampering | An attacker with access to Infinispan/session storage could modify the `FORCE_LEVEL_OF_AUTHENTICATION` or `REQUESTED_LEVEL_OF_AUTHENTICATION` session notes to bypass step-up enforcement | Host/OS Access | DF09 | Session storage is in-memory (Infinispan) and requires host-level access; Keycloak's session management provides integrity | Open |
| T04.I | Information Disclosure | The LoA map stored in session notes (JSON of level→timestamp pairs) reveals authentication timing and achieved levels if session storage is compromised | Host/OS Access | DF09 | Session data is in-memory and not persisted to disk; access requires Infinispan/JMX access | Mitigated |
| T04.E | Elevation of Privilege | The `Integer.parseInt` calls on session note values (`REQUESTED_LEVEL_OF_AUTHENTICATION`, `LEVEL_OF_AUTHENTICATION`) do not use try-catch, so corrupted session data could cause NumberFormatException, potentially disrupting the authentication flow for the affected user | Host/OS Access | DF04, DF09 | Session values are set by Keycloak itself from validated Integer values; corruption would require host-level access to Infinispan | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Internal state management — no external identity assertions |
| Repudiation | Session state changes are transient and part of the auth flow |
| Denial of Service | Session operations are per-user and bounded by Infinispan limits |
| Abuse | No business logic exposure — pure state storage |

---

## AcrUtils

**Trust Boundary:** Keycloak Server
**Role:** Resolves ACR-to-LoA and URI-to-LoA mappings from client/realm configuration
**Data Flows:** DF05, DF08, DF10
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. AcrUtils is an internal library with no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T05.E | Elevation of Privilege | When the `acr.uri.map` realm attribute is empty/missing AND the client has no ACR-to-LoA map, `getUriLoaMap()` returns an empty map. This causes `SamlService` to silently skip ALL step-up enforcement because `!acrLoaMap.isEmpty()` evaluates to false. An admin who configures the step-up authentication flow but forgets the SAML URI mapping gets no LoA protection | Privileged User | DF05, DF10 | No validation exists to warn admins that the URI map is missing when step-up SAML is enabled | Open |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T05.T | Tampering | Malformed JSON in the `acr.loa.map` or `acr.uri.map` realm/client attributes causes `parseAcrLoaMap` or `parseAcrUriMap` to catch IOException and return an empty map, silently disabling step-up for all SAML clients in the realm | Admin Credentials | DF10 | JSON parsing failures are logged at WARN level; Admin API should validate JSON format on write | Open |
| T05.A | Abuse | The `enforceMinimumAcr` method removes all ACR values below the minimum and replaces with the minimum. If the minimum ACR value is misconfigured to a non-existent URI, all step-up requests would fail with error responses, effectively locking users out of SAML authentication | Admin Credentials | DF05 | Admin API does not validate that minimum ACR values exist in the ACR-LoA map | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Configuration utility — no identity claims |
| Repudiation | Configuration reads are deterministic and reproducible |
| Information Disclosure | Configuration values are not exposed to external actors |
| Denial of Service | Configuration reads are lightweight with no amplification |

---

## LoAUtil

**Trust Boundary:** Keycloak Server
**Role:** Reads LoA configuration from browser authentication flow conditions
**Data Flows:** DF07, DF11
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. LoAUtil is an internal library with no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

*No Tier 2 threats identified.*

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T06.E | Elevation of Privilege | Invalid LoA level configuration in ConditionalLoaAuthenticator (non-numeric `level` value) causes `getLevelFromLoaConditionConfiguration` to return null, which is filtered out. If ALL LoA conditions have invalid levels, `getLoaMaxAgesConfiguredInRealmBrowserFlow` returns an empty map, falling back to default LoA values (0 and 1), effectively disabling multi-level step-up | Admin Credentials | DF11 | Invalid level values are logged at WARN level; the fallback to defaults provides basic LoA support | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Internal utility — no identity claims |
| Tampering | Read-only access to flow configuration |
| Repudiation | No actions that require audit trail |
| Information Disclosure | No sensitive data exposed — LoA levels are not secret |
| Denial of Service | Configuration reads are cached and lightweight |
| Abuse | No business logic that can be independently misused |

---

## AuthenticationSession

**Trust Boundary:** Data Layer
**Role:** In-memory/Infinispan storage for authentication session notes including LoA state
**Data Flows:** DF09
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. AuthenticationSession has no listener (Min Prerequisite: Host/OS Access).*

#### Tier 2 — Conditional Risk

*No Tier 2 threats identified.*

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T07.T | Tampering | An attacker with access to the Infinispan cache could modify the LoA-related session notes (FORCE_LEVEL_OF_AUTHENTICATION, REQUESTED_LEVEL_OF_AUTHENTICATION, LOA_MAP) to bypass step-up requirements for active sessions | Host/OS Access | DF09 | Infinispan access requires JMX/host access; session data is transient and expires | Open |
| T07.I | Information Disclosure | Authentication session notes contain the LoA map (JSON of level→auth-timestamp pairs) which reveals when each LoA level was achieved. If session data is accessed, this leaks authentication timing information | Host/OS Access | DF09 | Session data is in-memory only; Infinispan can be configured with encryption | Mitigated |
| T07.E | Elevation of Privilege | The SAML_AUTHN_CONTEXT_CLASS_REF session note stores the requested ACR value as a plain string. If modified to a higher-LoA URI, the response mapper would include a false ClassRef in the SAML response, making the SP believe a higher LoA was achieved | Host/OS Access | DF09 | Session integrity depends on Infinispan access controls; the mapper also checks against the actual achieved LoA level | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Data store — no identity assertions |
| Repudiation | Session state is transient and not an audit source |
| Denial of Service | Infinispan has built-in eviction and memory management |
| Abuse | Data store — no business logic |

---

## RealmConfig

**Trust Boundary:** Data Layer
**Role:** JPA-backed storage for realm/client attributes including ACR-to-LoA and ACR-to-URI mappings
**Data Flows:** DF10, DF11
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. RealmConfig is accessed via Admin API which requires authentication (Min Prerequisite: Privileged User).*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T08.T | Tampering | A privileged admin modifies the acr.loa.map or acr.uri.map to misconfigure step-up levels, either disabling step-up (empty map) or mapping a low-level ClassRef to a high LoA number, creating a false sense of security | Privileged User | DF10 | Admin API requires realm-admin role; configuration changes are logged in admin events | Open |
| T08.E | Elevation of Privilege | The minimum_acr_value client attribute is not validated against the acr.loa.map. Setting it to a value not in the map causes the minimum enforcement to be silently bypassed (minLevel becomes Integer.MIN_VALUE, which is less than any configured level) | Privileged User | DF10 | No input validation at the API level for consistency between minimum ACR and the LoA map | Open |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T08.A | Abuse | An admin could configure overlapping or contradictory ACR-to-LoA mappings between realm-level and client-level attributes, causing inconsistent step-up behavior across different SAML clients in the same realm | Admin Credentials | DF10 | Client-level map takes precedence over realm-level; but admin intent may not match this hierarchy | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Protected by Admin API authentication |
| Repudiation | Admin API generates admin events for configuration changes |
| Information Disclosure | Configuration is only accessible to authorized admins |
| Denial of Service | Database operations are bounded by JPA connection pool |
