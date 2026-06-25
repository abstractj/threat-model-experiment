# Security Findings

---

## Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 findings identified for this repository. All SCIM endpoints require OAuth2 bearer token authentication with audience validation, enforced at ScimRealmResourceFactory.*

---

## Tier 2 — Conditional Risk (Authenticated / Single Prerequisite)

### FIND-01: No Rate Limiting on SCIM API Endpoints

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Important |
| CVSS 4.0 | 5.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L) |
| CWE | [CWE-770](https://cwe.mitre.org/data/definitions/770.html): Allocation of Resources Without Limits or Throttling |
| OWASP | A10:2025 – Mishandling of Exceptional Conditions |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience |
| Remediation Effort | Medium |
| Mitigation Type | Standard Mitigation |
| Component | ScimRealmResourceFactory, ScimResourceTypeResource |
| Related Threats | [T01.D](2-stride-analysis.md#scimrealmresourcefactory), [T02.D](2-stride-analysis.md#scimresourcetyperesource) |

#### Description

The SCIM API has no rate limiting or throttling at the application layer. An authenticated client with a valid bearer token can send unlimited requests to any SCIM endpoint (create, read, update, delete, search). This could lead to denial of service through resource exhaustion — particularly for write operations that create users/groups in the database and search operations that execute complex JPA queries.

#### Evidence

**Prerequisite basis:** ScimRealmResourceFactory requires bearer token with `{realm}/scim/v2` audience (`scim/services/src/main/java/org/keycloak/scim/services/ScimRealmResourceFactory.java:80`). No rate limiting middleware is applied after authentication.

No rate limiting configuration or middleware exists in the SCIM services module. The `ScimResourceTypeResource` processes all requests without throttling (`scim/services/src/main/java/org/keycloak/scim/services/ScimResourceTypeResource.java`).

#### Remediation

Implement rate limiting at the SCIM API layer or configure rate limiting in the reverse proxy/WAF in front of Keycloak. Options include:
1. Keycloak-level: Add a JAX-RS filter that tracks request counts per client/token and returns HTTP 429 when exceeded.
2. Infrastructure-level: Configure rate limits on the `/realms/*/scim/v2/*` path pattern in the reverse proxy.

#### Verification

Send rapid SCIM requests (e.g., 100 GETs in 10 seconds) using a valid token and verify that HTTP 429 responses are returned after the threshold is exceeded.

---

### FIND-02: No Payload Size Limit on SCIM Request Bodies

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N) |
| CWE | [CWE-400](https://cwe.mitre.org/data/definitions/400.html): Uncontrolled Resource Consumption |
| OWASP | A10:2025 – Mishandling of Exceptional Conditions |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience |
| Remediation Effort | Low |
| Mitigation Type | Standard Mitigation |
| Component | ScimResourceTypeResource |
| Related Threats | [T02.T](2-stride-analysis.md#scimresourcetyperesource), [T02.D](2-stride-analysis.md#scimresourcetyperesource) |

#### Description

The `parseResourceTypePayload` method in `ScimResourceTypeResource` reads the entire `InputStream` into a Jackson-deserialized object without enforcing any payload size limit. An authenticated attacker could send extremely large JSON payloads (e.g., a User with thousands of extension attributes or a PATCH request with thousands of operations) to consume server memory. The PATCH endpoint also has no limit on the number of operations in a `PatchRequest`.

#### Evidence

**Prerequisite basis:** Bearer token authentication required (`ScimRealmResourceFactory.java:43`). Payload parsing at `scim/services/src/main/java/org/keycloak/scim/services/ScimResourceTypeResource.java:242-250`.

```java
private R parseResourceTypePayload(InputStream is) {
    return (R) JsonSerialization.readValue(is, resourceTypeClazz);
}
```

No size check on `is` before deserialization. PATCH operations iterated without count limit at `scim/core/src/main/java/org/keycloak/scim/resource/spi/AbstractScimResourceTypeProvider.java:121-139`.

#### Remediation

1. Wrap the `InputStream` with a `LimitedInputStream` that throws an exception after a configurable maximum (e.g., 1MB).
2. Add a limit on the number of PATCH operations per request (e.g., 100).
3. Configure Quarkus `quarkus.http.limits.max-body-size` if not already set.

#### Verification

Send a SCIM POST/PUT request with a payload exceeding the configured limit and verify a 413 (Payload Too Large) response is returned.

---

### FIND-03: SCIM Filter Complexity Not Bounded — Potential for Query-Based DoS

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:L) |
| CWE | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html): Inefficient Regular Expression Complexity |
| OWASP | A10:2025 – Mishandling of Exceptional Conditions |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience |
| Remediation Effort | Medium |
| Mitigation Type | Standard Mitigation |
| Component | FilterUtils, ScimJPAPredicateEvaluator, ScimJPAPredicateProvider |
| Related Threats | [T06.D](2-stride-analysis.md#filterutils), [T07.D](2-stride-analysis.md#scimjpapredicateevaluator), [T08.D](2-stride-analysis.md#scimjpapredicateprovider) |

#### Description

SCIM filter expressions have no complexity bounds. An authenticated client can craft deeply nested filters with many OR/AND branches (e.g., `(a eq "1" or a eq "2" or ... or a eq "1000")`), leading to: (1) ANTLR parser resource consumption during AST construction, (2) large JPA predicate trees that translate to complex SQL queries, and (3) database performance degradation from leading-wildcard LIKE patterns generated by the `co` (contains) operator (`LIKE '%value%'`). The `co` operator generates unindexable queries on the `attributes` join table.

#### Evidence

**Prerequisite basis:** Bearer token authentication required. Filter expressions are user-controlled via the `filter` query parameter.

- No depth/breadth limit in parser: `scim/core/src/main/java/org/keycloak/scim/filter/FilterUtils.java:22-46`
- No predicate tree size limit: `scim/model/src/main/java/org/keycloak/scim/model/filter/ScimJPAPredicateEvaluator.java:36-46`
- Leading wildcard LIKE: `scim/model/src/main/java/org/keycloak/scim/model/filter/ScimJPAPredicateProvider.java:49` generates `"%" + escapeLike(val.toString()) + "%"`
- Join to `attributes` table: `scim/model/src/main/java/org/keycloak/scim/model/filter/ScimJPAPredicateProvider.java:138` creates `LEFT JOIN` on custom attributes

#### Remediation

1. Add a maximum filter expression depth (e.g., 10 levels of nesting) and maximum clause count (e.g., 50 OR/AND terms) in `FilterUtils.parseFilter()`.
2. Consider restricting the `co` operator on custom attributes, or adding a minimum value length for `co`/`sw`/`ew` operators.
3. Set JPA query timeouts via `jakarta.persistence.query.timeout` hint on criteria queries.

#### Verification

Send a SCIM search request with a filter containing 100+ OR clauses and verify the server rejects it with a 400 error before executing the database query. Test a `co` filter on a large attribute table and verify the query completes within a reasonable time.

---

### FIND-04: Count/Total Results May Leak Existence of Permission-Restricted Resources

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Low |
| CVSS 4.0 | 2.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-203](https://cwe.mitre.org/data/definitions/203.html): Observable Discrepancy |
| OWASP | A01:2025 – Broken Access Control |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience |
| Remediation Effort | Medium |
| Mitigation Type | Custom Mitigation |
| Component | AbstractScimResourceTypeProvider |
| Related Threats | [T05.I](2-stride-analysis.md#abstractscimresourcetypeprovider) |

#### Description

The `getAll()` method in `AbstractScimResourceTypeProvider` filters out resources the client cannot view (by catching `ForbiddenException` per item), but the `count()` method (called separately in `ScimResourceTypeResource.search()`) may use a different query that includes resources the client cannot view. This causes a discrepancy between `totalResults` in the `ListResponse` and the actual number of returned resources, revealing the existence of permission-restricted resources.

#### Evidence

**Prerequisite basis:** Bearer token with SCIM audience required; FGAP QUERY/VIEW permission required.

- `getAll()` filters per-item: `scim/core/src/main/java/org/keycloak/scim/resource/spi/AbstractScimResourceTypeProvider.java:86-98`
- `count()` called separately: `scim/services/src/main/java/org/keycloak/scim/services/ScimResourceTypeResource.java:145`
- User count uses `session.users().getUsersCount(realm, false)` which does not apply FGAP filters: `scim/model/src/main/java/org/keycloak/scim/model/user/UserResourceTypeProvider.java:183`

#### Remediation

Ensure `count()` applies the same FGAP authorization filters as `getAll()`. For users, use a count query that includes the `AdminPermissionsSchema.applyAuthorizationFilters()` predicates. Alternatively, compute `totalResults` from the filtered result set rather than a separate count query.

#### Verification

Create a realm with users having different FGAP permissions. As a client with restricted VIEW, call GET `/scim/v2/Users` and compare `totalResults` with the number of actually returned `Resources`. They should match.

---

### FIND-05: Bulk User/Group Enumeration via Pagination

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Low |
| CVSS 4.0 | 2.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-200](https://cwe.mitre.org/data/definitions/200.html): Exposure of Sensitive Information to an Unauthorized Actor |
| OWASP | A01:2025 – Broken Access Control |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience and QUERY/VIEW permission |
| Remediation Effort | Low |
| Mitigation Type | Standard Mitigation |
| Component | ScimResourceTypeResource, UserResourceTypeProvider |
| Related Threats | [T02.A](2-stride-analysis.md#scimresourcetyperesource), [T03.A](2-stride-analysis.md#userresourcetypeprovider) |

#### Description

A SCIM client with VIEW permissions can enumerate all users and groups in a realm by paginating through the GET endpoint. While this is expected SCIM behavior for provisioning clients, a compromised or malicious client credential could harvest the entire user directory including usernames, emails, and enterprise attributes. The `DEFAULT_MAX_RESULTS` caps page size but does not prevent repeated paginated requests.

#### Evidence

**Prerequisite basis:** Bearer token with SCIM audience and FGAP VIEW permission required.

- Pagination support: `scim/services/src/main/java/org/keycloak/scim/services/ScimResourceTypeResource.java:110-126` (startIndex, count parameters)
- `DEFAULT_MAX_RESULTS` applied: `scim/model/src/main/java/org/keycloak/scim/model/user/UserResourceTypeProvider.java:140`

#### Remediation

1. Ensure SCIM client credentials are tightly scoped with minimum necessary FGAP permissions.
2. Monitor SCIM API usage for anomalous bulk enumeration patterns (e.g., rapid sequential pagination through all users).
3. Consider implementing an audit alert for SCIM clients that enumerate more than a configurable threshold of resources.

#### Verification

Review admin event logs after a bulk enumeration attempt and verify monitoring alerts are triggered.

---

### FIND-06: PATCH Operations May Bypass Group Member Management Restriction

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-285](https://cwe.mitre.org/data/definitions/285.html): Improper Authorization |
| OWASP | A01:2025 – Broken Access Control |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience and MANAGE permission |
| Remediation Effort | Medium |
| Mitigation Type | Custom Mitigation |
| Component | GroupResourceTypeProvider |
| Related Threats | [T04.T](2-stride-analysis.md#groupresourcetypeprovider) |

#### Description

The `GroupResourceTypeProvider.update()` method explicitly blocks member management by rejecting requests that include a non-empty `members` list. However, the PATCH endpoint processes operations through the `GroupCoreModelSchema`, and it is unclear whether PATCH `add` or `replace` operations targeting the `members` path are similarly blocked. If the schema handles `members` PATCH operations, a client could bypass the PUT restriction to add/remove group members via PATCH.

#### Evidence

**Prerequisite basis:** Bearer token with SCIM audience and FGAP MANAGE permission required.

- PUT blocks members: `scim/model/src/main/java/org/keycloak/scim/model/group/GroupResourceTypeProvider.java:86-89`
- PATCH delegates to schema: `scim/core/src/main/java/org/keycloak/scim/resource/spi/AbstractScimResourceTypeProvider.java:121-139`
- PATCH applies operations per-schema with `add`, `replace`, `remove` ops

#### Remediation

Verify that `GroupCoreModelSchema` rejects or ignores PATCH operations targeting the `members` attribute path. If not already handled, add explicit validation in the PATCH flow that throws `ModelValidationException` for member management operations, consistent with the PUT restriction.

#### Verification

Send a PATCH request to a group with an `add` operation targeting `members` and verify a 400 error is returned. Test with `replace` and `remove` operations on `members` as well.

---

### FIND-07: Admin User/Group Protection Relies on Single Boolean Check

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-863](https://cwe.mitre.org/data/definitions/863.html): Incorrect Authorization |
| OWASP | A01:2025 – Broken Access Control |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience and MANAGE permission |
| Remediation Effort | Low |
| Mitigation Type | Existing Control |
| Component | UserResourceTypeProvider, GroupResourceTypeProvider |
| Related Threats | [T03.E](2-stride-analysis.md#userresourcetypeprovider), [T04.E](2-stride-analysis.md#groupresourcetypeprovider) |

#### Description

The SCIM API protects admin users and groups via `isManageable()` checks that delegate to `isAdminUser()` and `isAdminGroup()`. These checks are AND-ed with FGAP permission checks in `hasPermission()`. While the current implementation is correct, the protection relies on a single control point in `AbstractScimResourceTypeProvider.hasPermission()`. If a subclass overrides `hasPermission()` without calling `isManageable()`, admin protection could be bypassed. The admin user representation is also intentionally reduced (returning only `id` and `userName`), but this behavior should be verified to not leak other attributes through extension schemas.

#### Evidence

**Prerequisite basis:** Bearer token with SCIM audience and FGAP MANAGE permission required.

- `isManageable()` for users: `scim/model/src/main/java/org/keycloak/scim/model/user/UserResourceTypeProvider.java:248-250`
- `isManageable()` for groups: `scim/model/src/main/java/org/keycloak/scim/model/group/GroupResourceTypeProvider.java:215-217`
- `hasPermission()` AND logic: `scim/core/src/main/java/org/keycloak/scim/resource/spi/AbstractScimResourceTypeProvider.java:200-206`

#### Remediation

1. Add integration tests that specifically verify admin users/groups cannot be modified via SCIM PATCH, PUT, and DELETE operations.
2. Consider making `isManageable()` enforcement non-overridable (final method or template method pattern) to prevent accidental bypass in future resource type providers.

#### Verification

Attempt to PATCH, PUT, or DELETE an admin user and admin group via SCIM and verify 403 Forbidden responses are returned in all cases.

---

### FIND-08: Audit Log Does Not Include SCIM-Specific Context

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Low |
| CVSS 4.0 | 2.0 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-778](https://cwe.mitre.org/data/definitions/778.html): Insufficient Logging |
| OWASP | A09:2025 – Security Logging & Alerting Failures |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Requires valid OAuth2 bearer token with SCIM audience |
| Remediation Effort | Low |
| Mitigation Type | Custom Mitigation |
| Component | ScimRealmResourceFactory |
| Related Threats | [T01.R](2-stride-analysis.md#scimrealmresourcefactory) |

#### Description

While the SCIM API logs mutating operations via `AdminEventBuilder`, the audit trail does not include SCIM-specific context such as the SCIM filter expression used for searches, the SCIM client source IP, or the specific token claims used for authentication. Failed authentication attempts are logged at DEBUG level only, which may not be captured in production logging configurations. This limits forensic capability when investigating SCIM-related security incidents.

#### Evidence

**Prerequisite basis:** Bearer token authentication at factory level.

- Auth failure logging at DEBUG: `scim/services/src/main/java/org/keycloak/scim/services/ScimRealmResourceFactory.java:47` — `logger.debug("SCIM request rejected: no valid bearer token provided")`
- CRUD logging at DEBUG: `scim/services/src/main/java/org/keycloak/scim/services/ScimResourceTypeResource.java:79` — `logger.debugf("SCIM CREATE...")`
- AdminEvent includes operation type and resource path but not filter expressions or search parameters

#### Remediation

1. Log authentication failures at WARN level instead of DEBUG to ensure they appear in production logs.
2. Include SCIM filter expressions in admin events for search operations.
3. Consider structured logging that includes the SCIM operation type, resource type, and client identity for all requests.

#### Verification

Review Keycloak admin events after SCIM operations and verify that the audit trail contains sufficient context to reconstruct the client's actions.

---

## Tier 3 — Defense-in-Depth (Prior Compromise / Host Access)

### FIND-09: Database Query Complexity Not Bounded for SCIM Filters

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Low |
| CVSS 4.0 | 2.4 (CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N) |
| CWE | [CWE-400](https://cwe.mitre.org/data/definitions/400.html): Uncontrolled Resource Consumption |
| OWASP | A10:2025 – Mishandling of Exceptional Conditions |
| Exploitation Prerequisites | Internal Network + Authenticated User |
| Exploitability Tier | Tier 3 — Requires both authenticated access and queries complex enough to impact shared database |
| Remediation Effort | Medium |
| Mitigation Type | Standard Mitigation |
| Component | KeycloakDatabase |
| Related Threats | [T09.D](2-stride-analysis.md#keycloakdatabase) |

#### Description

Complex SCIM filter queries that generate JPA criteria with multiple LEFT JOINs to the `attributes` table and leading-wildcard LIKE patterns can cause significant database load on shared database instances. On production systems with large user populations, these queries could cause lock contention and affect other Keycloak operations (login flows, admin console). The impact requires both a malicious authenticated client AND a large enough dataset to make the queries expensive, hence Tier 3.

#### Evidence

**Prerequisite basis:** Requires authenticated SCIM access AND database-level impact, which typically requires internal network access to a shared database instance.

- LEFT JOIN on attributes: `scim/model/src/main/java/org/keycloak/scim/model/filter/ScimJPAPredicateProvider.java:138`
- No query timeout hint: JPA queries in `UserResourceTypeProvider.getModels()` and `GroupResourceTypeProvider.getModels()` do not set `jakarta.persistence.query.timeout`

#### Remediation

1. Set `jakarta.persistence.query.timeout` on SCIM filter queries to prevent long-running queries.
2. Add database connection pool monitoring for SCIM-originated queries.
3. Consider query plan analysis for SCIM filter patterns and add indexes for commonly filtered custom attributes.

#### Verification

Execute a complex SCIM filter query on a database with 100K+ users and verify the query completes within the configured timeout. Monitor database connection pool metrics during the test.

---

## Threat Coverage Verification

| Threat ID | Finding ID | Status |
|-----------|------------|--------|
| T01.S | FIND-01 | ✅ Covered (FIND-01) |
| T01.R | FIND-08 | ✅ Covered (FIND-08) |
| T01.I | — | ✅ Mitigated (FIND-08) |
| T01.D | FIND-01 | ✅ Covered (FIND-01) |
| T02.T | FIND-02 | ✅ Covered (FIND-02) |
| T02.I | — | 🔄 Mitigated by Platform |
| T02.D | FIND-02 | ✅ Covered (FIND-02) |
| T02.A | FIND-05 | ✅ Covered (FIND-05) |
| T03.T | — | 🔄 Mitigated by Platform |
| T03.I | — | 🔄 Mitigated by Platform |
| T03.E | FIND-07 | ✅ Covered (FIND-07) |
| T03.A | FIND-05 | ✅ Covered (FIND-05) |
| T04.T | FIND-06 | ✅ Covered (FIND-06) |
| T04.E | FIND-07 | ✅ Covered (FIND-07) |
| T04.A | FIND-05 | ✅ Covered (FIND-05) |
| T05.I | FIND-04 | ✅ Covered (FIND-04) |
| T05.E | — | 🔄 Mitigated by Platform |
| T06.D | FIND-03 | ✅ Covered (FIND-03) |
| T07.D | FIND-03 | ✅ Covered (FIND-03) |
| T08.T | — | 🔄 Mitigated by Platform |
| T08.I | — | 🔄 Mitigated by Platform |
| T08.D | FIND-03 | ✅ Covered (FIND-03) |
| T09.I | — | 🔄 Mitigated by Platform |
| T09.D | FIND-09 | ✅ Covered (FIND-09) |
