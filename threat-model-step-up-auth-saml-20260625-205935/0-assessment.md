# Security Assessment

---

## Report Files

| File | Description |
|------|-------------|
| [0-assessment.md](0-assessment.md) | This document — executive summary, risk rating, action plan, metadata |
| [0.1-architecture.md](0.1-architecture.md) | Architecture overview, components, scenarios, tech stack |
| [1-threatmodel.md](1-threatmodel.md) | Threat model DFD diagram with element, flow, and boundary tables |
| [1.1-threatmodel.mmd](1.1-threatmodel.mmd) | Pure Mermaid DFD source file |
| [2-stride-analysis.md](2-stride-analysis.md) | Full STRIDE-A analysis for all components |
| [3-findings.md](3-findings.md) | Prioritized security findings with remediation |

---

## Executive Summary

Step-up Authentication for SAML extends Keycloak's Level of Assurance (LoA) framework to the SAML 2.0 protocol, allowing Service Providers to request specific authentication strength levels via the `RequestedAuthnContext` element. This is a preview feature gated by `STEP_UP_AUTHENTICATION_SAML` and depends on the base `STEP_UP_AUTHENTICATION` feature. The feature integrates deeply with Keycloak's existing authentication flow system, session management, and ACR-to-LoA mapping infrastructure.

The security posture of this feature is generally sound for its preview status, with strong platform-level protections inherited from Keycloak's SAML implementation (XML parsing hardening, session binding, replay protection). However, the analysis identified several configuration-sensitive paths where admin misconfiguration can silently disable step-up enforcement without any error feedback, creating a false sense of security. The most significant concern is the ability to tamper with unsigned SAML AuthnRequests to bypass step-up requirements when client signature verification is disabled.

The analysis covers 10 system elements across 2 trust boundaries.

### Risk Rating: Moderate

The overall risk rating is Moderate. While one Tier 1 finding (FIND-01) exists for unsigned AuthnRequest tampering, it requires the SAML client to have signature verification explicitly disabled — a non-default configuration. The majority of findings (Tier 2) relate to silent failure modes under admin misconfiguration, which are important to address but require privileged access to exploit. Tier 3 findings involve host-level access to session storage, which is a standard defense-in-depth concern. The feature's preview status means these issues should be addressed before the feature is promoted to supported.

> **Note on threat counts:** This analysis identified 28 threats across 8 components. This count reflects comprehensive STRIDE-A coverage, not systemic insecurity. Of these, **2 are directly exploitable** without prerequisites (Tier 1). The remaining 26 represent conditional risks and defense-in-depth considerations.

---

## Action Summary

| Tier | Description | Threats | Findings | Priority |
|------|-------------|---------|----------|----------|
| [Tier 1](3-findings.md#tier-1--direct-exposure-no-prerequisites) | Directly exploitable | 2 | 1 | 🔴 Critical Risk |
| [Tier 2](3-findings.md#tier-2--conditional-risk-authenticated--single-prerequisite) | Requires authenticated access | 11 | 4 | 🟠 Elevated Risk |
| [Tier 3](3-findings.md#tier-3--defense-in-depth-prior-compromise--host-access) | Requires prior compromise | 15 | 3 | 🟡 Moderate Risk |
| **Total** | | **28** | **8** | |

### Priority by Tier and CVSS Score (Top 10)

| Finding | Tier | CVSS Score | SDL Severity | Title |
|---------|------|------------|-------------|-------|
| [FIND-01](3-findings.md#find-01-requestedauthncontext-tampering-via-unsigned-saml-authnrequest) | T1 | 7.1 | Important | RequestedAuthnContext Tampering via Unsigned SAML AuthnRequest |
| [FIND-02](3-findings.md#find-02-silent-step-up-bypass-when-uri-to-loa-map-is-missing) | T2 | 6.9 | Important | Silent Step-Up Bypass When URI-to-LoA Map Is Missing |
| [FIND-05](3-findings.md#find-05-invalid-minimum-acr-value-silently-disables-minimum-loa-enforcement) | T2 | 5.3 | Moderate | Invalid Minimum ACR Value Silently Disables Minimum LoA Enforcement |
| [FIND-03](3-findings.md#find-03-loa-mismatch-produces-successful-response-without-authncontextclassref) | T2 | 5.3 | Moderate | LoA Mismatch Produces Successful Response Without AuthnContextClassRef |
| [FIND-04](3-findings.md#find-04-missing-audit-events-for-step-up-authentication-decisions) | T2 | 4.3 | Moderate | Missing Audit Events for Step-Up Authentication Decisions |
| [FIND-08](3-findings.md#find-08-session-note-tampering-can-forge-loa-claims-in-saml-response) | T3 | 5.6 | Moderate | Session Note Tampering Can Forge LoA Claims in SAML Response |
| [FIND-06](3-findings.md#find-06-malformed-acr-map-json-silently-disables-step-up) | T3 | 4.5 | Moderate | Malformed ACR Map JSON Silently Disables Step-Up |
| [FIND-07](3-findings.md#find-07-invalid-uri-acr-values-silently-omit-authncontextclassref-from-response) | T3 | 3.4 | Low | Invalid URI ACR Values Silently Omit AuthnContextClassRef from Response |

### Quick Wins

| Finding | Title | Why Quick |
|---------|-------|-----------|
| [FIND-05](3-findings.md#find-05-invalid-minimum-acr-value-silently-disables-minimum-loa-enforcement) | Invalid Minimum ACR Value Silently Disables Minimum LoA Enforcement | Low effort — add validation in Admin API to check minimum_acr_value exists in LoA map |
| [FIND-07](3-findings.md#find-07-invalid-uri-acr-values-silently-omit-authncontextclassref-from-response) | Invalid URI ACR Values Silently Omit AuthnContextClassRef from Response | Low effort — add URI syntax validation when writing ACR map attributes via Admin API |
| [FIND-06](3-findings.md#find-06-malformed-acr-map-json-silently-disables-step-up) | Malformed ACR Map JSON Silently Disables Step-Up | Low effort — add JSON schema validation when writing acr.loa.map and acr.uri.map |
| [FIND-01](3-findings.md#find-01-requestedauthncontext-tampering-via-unsigned-saml-authnrequest) | RequestedAuthnContext Tampering via Unsigned SAML AuthnRequest | Low effort — warn at startup when step-up clients have signature verification disabled |
| [FIND-03](3-findings.md#find-03-loa-mismatch-produces-successful-response-without-authncontextclassref) | LoA Mismatch Produces Successful Response Without AuthnContextClassRef | Low effort — return SAML error response instead of success without ClassRef on mismatch |

---

## Analysis Context & Assumptions

### Analysis Scope
| Constraint | Description |
|------------|-------------|
| Scope | Step-up Authentication SAML feature — SAML protocol endpoint processing, LoA enforcement, ACR mapping, session state management, response transformation |
| Excluded | General SAML protocol implementation (signing, encryption, binding), OIDC step-up authentication, Admin UI configuration, Infinispan cluster security, database access controls |
| Focus Areas | Silent failure modes in LoA enforcement, configuration validation gaps, audit logging completeness, session state integrity |

### Infrastructure Context
| Category | Discovered from Codebase | Findings Affected |
|----------|--------------------------|-------------------|
| Feature Flag Gating | `common/src/main/java/org/keycloak/common/Profile.java` — preview feature requires explicit enablement | All findings (feature must be enabled) |
| SAML Signature Verification | `services/src/main/java/org/keycloak/protocol/saml/SamlService.java` — configurable per client via `saml.client.signature` | FIND-01 |
| Session Storage | `model/infinispan/` — Infinispan-based distributed cache for auth sessions | FIND-08 |
| ACR Configuration | `services/src/main/java/org/keycloak/protocol/oidc/utils/AcrUtils.java` — JSON-based realm/client attributes | FIND-02, FIND-05, FIND-06, FIND-07 |

### Needs Verification
| Item | Question | What to Check | Why Uncertain |
|------|----------|---------------|---------------|
| Infinispan encryption | Is Infinispan cache encryption enabled by default in production deployments? | Quarkus Infinispan extension configuration, deployment guides | FIND-08 severity depends on whether session data is encrypted at rest |
| SAML signature default | Is `saml.client.signature=true` enforced as a default for all new SAML clients? | SamlProtocolFactory default attribute registration | FIND-01 assumes signature verification can be disabled; need to verify the default and whether it can be changed |
| Admin API validation | Does the Admin API validate JSON format of realm attributes before persisting? | REST endpoint for realm attribute updates | FIND-06 assumes malformed JSON can reach the store layer |

### Finding Overrides
| Finding ID | Original Severity | Override | Justification | New Status |
|------------|-------------------|----------|---------------|------------|
| — | — | — | No overrides applied. Update this section after review. | — |

### Additional Notes

This feature is currently in preview status (`Profile.Feature.STEP_UP_AUTHENTICATION_SAML`). Several of the identified findings relate to configuration validation gaps that should be addressed before promoting the feature to supported status. The silent failure modes (FIND-02, FIND-05, FIND-06) are particularly concerning because they create a false sense of security — administrators may believe step-up authentication is enforced when it is silently bypassed due to misconfiguration.

---

## References Consulted

### Security Standards
| Standard | URL | How Used |
|----------|-----|----------|
| Microsoft SDL Bug Bar | https://www.microsoft.com/en-us/msrc/sdlbugbar | Severity classification for findings |
| OWASP Top 10:2025 | https://owasp.org/Top10/2025/ | Threat categorization and OWASP mapping |
| CVSS 4.0 | https://www.first.org/cvss/v4.0/specification-document | Risk scoring for findings |
| CWE | https://cwe.mitre.org/ | Weakness classification for findings |
| STRIDE | https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats | Threat enumeration methodology |
| SAML 2.0 Core | https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf | SAML AuthnContextClassRef and RequestedAuthnContext specification |
| SAML 2.0 AuthnContext | https://docs.oasis-open.org/security/saml/v2.0/saml-authn-context-2.0-os.pdf | Authentication context class reference URIs |

### Component Documentation
| Component | Documentation URL | Relevant Section |
|-----------|------------------|------------------|
| Keycloak Step-up Authentication | https://www.keycloak.org/docs/latest/server_admin/#_step-up-flow | Step-up authentication flow configuration |
| Keycloak SAML Client | https://www.keycloak.org/docs/latest/server_admin/#saml-clients | SAML client configuration and signature settings |
| Infinispan Session Cache | https://www.keycloak.org/docs/latest/server_admin/#_infinispan | Session storage and cache configuration |

---

## Report Metadata

| Field | Value |
|-------|-------|
| Source Location | `/home/abstractj/github/keycloak` |
| Git Repository | `abstractj/keycloak` |
| Git Branch | `main` |
| Git Commit | `43b67c60c9` (`2026-06-25 17:42:35 +0530`) |
| Model | `Claude Opus 4.6` |
| Machine Name | `ada.local` |
| Analysis Started | `2026-06-25T20:57:17Z` |
| Analysis Completed | `2026-06-25T21:13:06Z` |
| Duration | `~16 minutes` |
| Output Folder | `threat-model-step-up-auth-saml-20260625-205935` |
| Prompt | `let's target Step-up Authentication Saml (step-up-authentication-saml) dig into the codebase if you don't find it look at keycloak/keycloak for closed PRs` |

---

## Classification Reference

| Classification | Values |
|---------------|--------|
| **Exploitability Tiers** | **T1** Direct Exposure (no prerequisites) · **T2** Conditional Risk (single prerequisite) · **T3** Defense-in-Depth (multiple prerequisites or infrastructure access) |
| **STRIDE + Abuse** | **S** Spoofing · **T** Tampering · **R** Repudiation · **I** Information Disclosure · **D** Denial of Service · **E** Elevation of Privilege · **A** Abuse (feature misuse) |
| **SDL Severity** | `Critical` · `Important` · `Moderate` · `Low` |
| **Remediation Effort** | `Low` · `Medium` · `High` |
| **Mitigation Type** | `Redesign` · `Standard Mitigation` · `Custom Mitigation` · `Existing Control` · `Accept Risk` · `Transfer Risk` |
| **Threat Status** | `Open` · `Mitigated` · `Platform` |
| **Incremental Tags** | `[Existing]` · `[Fixed]` · `[Partial]` · `[New]` · `[Removed]` (incremental reports only) |
| **CVSS** | CVSS 4.0 vector with `CVSS:4.0/` prefix |
| **CWE** | Hyperlinked CWE ID (e.g., [CWE-306](https://cwe.mitre.org/data/definitions/306.html)) |
| **OWASP** | OWASP Top 10:2025 mapping (e.g., A01:2025 – Broken Access Control) |
