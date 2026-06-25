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

The Keycloak SCIM module provides an RFC 7644-compliant REST API for automated identity provisioning and deprovisioning. It is implemented as a Quarkus-based JAX-RS extension within the Keycloak server, exposing `/realms/{realm}/scim/v2/*` endpoints for user and group management. The module integrates with Keycloak's existing security infrastructure including OAuth2 bearer token authentication, token audience validation, Fine-Grained Access Permissions (FGAP), and admin event auditing.

The SCIM API has a strong authentication and authorization posture: all endpoints require a valid OAuth2 bearer token with a realm-specific audience claim, public clients are rejected, and FGAP enforces per-resource QUERY/VIEW/MANAGE scoping. Admin users and groups are protected from modification via dedicated `isManageable()` checks. Input handling benefits from ANTLR4-based filter parsing and JPA parameterized queries that prevent SQL injection.

The primary risk areas are resource consumption and operational concerns. The SCIM layer lacks rate limiting, payload size limits, and filter complexity bounds — which could be exploited by authenticated clients to cause denial of service through resource exhaustion or complex database queries. There are no Tier 1 (unauthenticated) findings.

The analysis covers 11 system elements across 2 trust boundaries.

### Risk Rating: Moderate

The overall risk rating is Moderate. All identified findings require authenticated access (Tier 2 or Tier 3), which significantly reduces exploitability. The most impactful findings relate to missing rate limiting and unbounded filter complexity, which could enable denial of service by a compromised SCIM client credential. No critical or directly exploitable vulnerabilities were identified.

> **Note on threat counts:** This analysis identified 24 threats across 9 components. This count reflects comprehensive STRIDE-A coverage, not systemic insecurity. Of these, **0 are directly exploitable** without prerequisites (Tier 1). The remaining 24 represent conditional risks and defense-in-depth considerations.

---

## Action Summary

| Tier | Description | Threats | Findings | Priority |
|------|-------------|---------|----------|----------|
| [Tier 1](3-findings.md#tier-1--direct-exposure-no-prerequisites) | Directly exploitable | 0 | 0 | 🔴 Critical Risk |
| [Tier 2](3-findings.md#tier-2--conditional-risk-authenticated--single-prerequisite) | Requires authenticated access | 23 | 8 | 🟠 Elevated Risk |
| [Tier 3](3-findings.md#tier-3--defense-in-depth-prior-compromise--host-access) | Requires prior compromise | 1 | 1 | 🟡 Moderate Risk |
| **Total** | | **24** | **9** | |

### Priority by Tier and CVSS Score (Top 10)

| Finding | Tier | CVSS Score | SDL Severity | Title |
|---------|------|------------|-------------|-------|
| [FIND-01](3-findings.md#find-01-no-rate-limiting-on-scim-api-endpoints) | T2 | 5.3 | Important | No Rate Limiting on SCIM API Endpoints |
| [FIND-03](3-findings.md#find-03-scim-filter-complexity-not-bounded--potential-for-query-based-dos) | T2 | 4.3 | Moderate | SCIM Filter Complexity Not Bounded |
| [FIND-02](3-findings.md#find-02-no-payload-size-limit-on-scim-request-bodies) | T2 | 4.3 | Moderate | No Payload Size Limit on SCIM Request Bodies |
| [FIND-06](3-findings.md#find-06-patch-operations-may-bypass-group-member-management-restriction) | T2 | 4.3 | Moderate | PATCH Operations May Bypass Group Member Management Restriction |
| [FIND-07](3-findings.md#find-07-admin-usergroup-protection-relies-on-single-boolean-check) | T2 | 4.3 | Moderate | Admin User/Group Protection Relies on Single Boolean Check |
| [FIND-04](3-findings.md#find-04-counttotal-results-may-leak-existence-of-permission-restricted-resources) | T2 | 2.3 | Low | Count/Total Results May Leak Existence of Permission-Restricted Resources |
| [FIND-05](3-findings.md#find-05-bulk-usergroup-enumeration-via-pagination) | T2 | 2.3 | Low | Bulk User/Group Enumeration via Pagination |
| [FIND-08](3-findings.md#find-08-audit-log-does-not-include-scim-specific-context) | T2 | 2.0 | Low | Audit Log Does Not Include SCIM-Specific Context |
| [FIND-09](3-findings.md#find-09-database-query-complexity-not-bounded-for-scim-filters) | T3 | 2.4 | Low | Database Query Complexity Not Bounded for SCIM Filters |

### Quick Wins

| Finding | Title | Why Quick |
|---------|-------|-----------|
| [FIND-02](3-findings.md#find-02-no-payload-size-limit-on-scim-request-bodies) | No Payload Size Limit on SCIM Request Bodies | Configure `quarkus.http.limits.max-body-size` or wrap InputStream with size limit — single config change |
| [FIND-08](3-findings.md#find-08-audit-log-does-not-include-scim-specific-context) | Audit Log Does Not Include SCIM-Specific Context | Change `logger.debug` to `logger.warn` for auth failures — single-line change per log statement |
| [FIND-07](3-findings.md#find-07-admin-usergroup-protection-relies-on-single-boolean-check) | Admin User/Group Protection Relies on Single Boolean Check | Add integration tests verifying admin protection — test-only change, no production code modification needed |

---

## Analysis Context & Assumptions

### Analysis Scope
| Constraint | Description |
|------------|-------------|
| Scope | Keycloak SCIM module (`scim/` directory) — core, model, services, client, tests |
| Excluded | Keycloak core server, OAuth2/OIDC flows, admin console, other realm resource providers, database-level security |
| Focus Areas | Authentication/authorization enforcement, input validation (filter parsing), data access patterns, resource consumption |

### Infrastructure Context
| Category | Discovered from Codebase | Findings Affected |
|----------|--------------------------|-------------------|
| Authentication | OAuth2 bearer token via `BearerTokenAuthenticator` (`ScimRealmResourceFactory.java`) | All findings (prerequisite basis) |
| Authorization | FGAP via `AdminPermissionsSchema` QUERY/VIEW/MANAGE scopes (`AbstractScimResourceTypeProvider.java`) | FIND-04, FIND-05, FIND-06, FIND-07 |
| Input Validation | ANTLR4 filter parser (`FilterUtils.java`), Jackson JSON deserialization, JPA parameterized queries | FIND-02, FIND-03 |
| Audit Logging | `AdminEventBuilder` for mutating operations (`ScimResourceTypeResource.java`) | FIND-08 |
| Admin Protection | `isAdminUser()` / `isAdminGroup()` checks (`UserResourceTypeProvider.java`, `GroupResourceTypeProvider.java`) | FIND-07 |

### Needs Verification
| Item | Question | What to Check | Why Uncertain |
|------|----------|---------------|---------------|
| Quarkus body size limit | Is `quarkus.http.limits.max-body-size` configured at the server level? | Check `application.properties` in `quarkus/server/` and production deployment configs | SCIM inherits Quarkus defaults, which may already limit request body size |
| GroupCoreModelSchema PATCH handling | Does `GroupCoreModelSchema.add()` handle `members` path? | Read `GroupCoreModelSchema.java` `add`/`replace`/`remove` methods | FIND-06 depends on whether PATCH can modify members |
| FGAP count query filtering | Does `count()` in `UserResourceTypeProvider` apply FGAP authorization filters? | Compare count query predicates with `getModels()` predicates | FIND-04 depends on whether count includes permission-restricted users |
| Reverse proxy rate limiting | Is rate limiting configured at the infrastructure level (nginx, HAProxy, etc.)? | Check production deployment configs and reverse proxy rules | FIND-01 severity depends on external infrastructure |

### Finding Overrides
| Finding ID | Original Severity | Override | Justification | New Status |
|------------|-------------------|----------|---------------|------------|
| — | — | — | No overrides applied. Update this section after review. | — |

### Additional Notes

The SCIM API is gated behind two feature flags: `Profile.isFeatureEnabled(Feature.SCIM_API)` at the server level and `realm.isScimApiEnabled()` per realm. This means the attack surface only exists when explicitly enabled. The module is currently a preview feature in Keycloak, so additional hardening is expected before GA release.

---

## References Consulted

### Security Standards
| Standard | URL | How Used |
|----------|-----|----------|
| Microsoft SDL Bug Bar | https://www.microsoft.com/en-us/msrc/sdlbugbar | Severity classification |
| OWASP Top 10:2025 | https://owasp.org/Top10/2025/ | Threat categorization |
| CVSS 4.0 | https://www.first.org/cvss/v4.0/specification-document | Risk scoring |
| CWE | https://cwe.mitre.org/ | Weakness classification |
| STRIDE | https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats | Threat enumeration |

### Component Documentation
| Component | Documentation URL | Relevant Section |
|-----------|------------------|------------------|
| SCIM 2.0 Protocol | https://datatracker.ietf.org/doc/html/rfc7644 | Protocol operations, filtering, patch |
| SCIM 2.0 Core Schema | https://datatracker.ietf.org/doc/html/rfc7643 | User, Group, Enterprise Extension schemas |
| Keycloak FGAP | https://www.keycloak.org/docs/latest/server_admin/ | Fine-grained admin permissions |
| Quarkus HTTP Configuration | https://quarkus.io/guides/http-reference | Request body limits, HTTP settings |
| ANTLR4 | https://www.antlr.org/ | Parser generation for SCIM filter expressions |

---

## Report Metadata

| Field | Value |
|-------|-------|
| Source Location | `/home/abstractj/github/keycloak/scim/` |
| Git Repository | `git@github.com:abstractj/keycloak.git` |
| Git Branch | `main` |
| Git Commit | `43b67c60c9` (`2026-06-25 17:42:35 +0530`) |
| Model | `claude-opus-4-6` |
| Machine Name | `ada.local` |
| Analysis Started | `2026-06-25 13:04:26 UTC` |
| Analysis Completed | `2026-06-25 13:11:30 UTC` |
| Duration | `~7 minutes` |
| Output Folder | `threat-model-scim-20260625-130426/` |
| Prompt | `let's do a threat model of the scim feature` |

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
