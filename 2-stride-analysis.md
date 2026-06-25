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
| ScimRealmResourceFactory | [Link](#scimrealmresourcefactory) | 1 | 0 | 1 | 1 | 1 | 0 | 0 | 4 | 0 | 4 | 0 | Medium |
| ScimResourceTypeResource | [Link](#scimresourcetyperesource) | 0 | 1 | 0 | 1 | 1 | 0 | 1 | 4 | 0 | 4 | 0 | Medium |
| UserResourceTypeProvider | [Link](#userresourcetypeprovider) | 0 | 1 | 0 | 1 | 0 | 1 | 1 | 4 | 0 | 4 | 0 | High |
| GroupResourceTypeProvider | [Link](#groupresourcetypeprovider) | 0 | 1 | 0 | 0 | 0 | 1 | 1 | 3 | 0 | 3 | 0 | Medium |
| AbstractScimResourceTypeProvider | [Link](#abstractscimresourcetypeprovider) | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 2 | 0 | 2 | 0 | Medium |
| FilterUtils | [Link](#filterutils) | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 1 | 0 | Low |
| ScimJPAPredicateEvaluator | [Link](#scimjpapredicateevaluator) | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 1 | 0 | Low |
| ScimJPAPredicateProvider | [Link](#scimjpapredicateprovider) | 0 | 1 | 0 | 1 | 1 | 0 | 0 | 3 | 0 | 3 | 0 | Medium |
| KeycloakDatabase | [Link](#keycloakdatabase) | 0 | 0 | 0 | 1 | 1 | 0 | 0 | 2 | 0 | 1 | 1 | Medium |
| **Totals** | | **1** | **4** | **1** | **6** | **6** | **3** | **3** | **24** | **0** | **23** | **1** | |

---

## ScimRealmResourceFactory

**Trust Boundary:** KeycloakServer
**Role:** Entry point for all SCIM API requests; validates bearer tokens, audience, and rejects public clients
**Data Flows:** DF01, DF03
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified. All SCIM endpoints require bearer token authentication enforced at this component.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T01.S | Spoofing | Stolen or leaked OAuth2 bearer token used to authenticate as a legitimate SCIM client | Authenticated User | DF01 | Token expiration, token revocation, audience validation restricts token scope to `{realm}/scim/v2` | Open |
| T01.R | Repudiation | SCIM operations performed with a valid token but the actor identity is not linked to the audit trail beyond the client ID | Authenticated User | DF01 | AdminEventBuilder logs CREATE/UPDATE/DELETE with client context; however, the SCIM layer does not log the specific token claims or client IP independently | Open |
| T01.I | Information Disclosure | Error responses may leak internal state; the `ErrorResponse` includes status and detail strings that could reveal server internals when exceptions occur | Authenticated User | DF01 | Error handler in `Error.java` catches specific exceptions and returns controlled messages; however unexpected exceptions fall through to a generic 500 with `"An unexpected error occurred"` | Mitigated |
| T01.D | Denial of Service | Authenticated client sends high-volume requests to SCIM endpoints; no rate limiting visible at the SCIM layer | Authenticated User | DF01 | No SCIM-specific rate limiting; relies on external infrastructure (reverse proxy, WAF) | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Tampering | Factory only performs authentication validation, does not persist data |
| Elevation of Privilege | Audience validation and public client rejection prevent privilege escalation at the entry point |
| Abuse | No business logic beyond authentication gating |

---

## ScimResourceTypeResource

**Trust Boundary:** KeycloakServer
**Role:** Generic JAX-RS CRUD endpoint dispatching to resource type providers
**Data Flows:** DF03, DF04, DF05
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T02.T | Tampering | Malformed JSON payloads could exploit Jackson deserialization; the `parseResourceTypePayload` method reads raw `InputStream` into typed objects | Authenticated User | DF04, DF05 | Jackson `@JsonProperty` annotations control deserialization; `UnrecognizedPropertyException` is caught and returned as 400; however no explicit payload size limit is enforced at this layer | Open |
| T02.I | Information Disclosure | The `attributes` and `excludedAttributes` query parameters allow clients to request specific SCIM attributes; a client could probe which attributes exist by iterating attribute names | Authenticated User | DF04, DF05 | FGAP VIEW permission check controls which users/groups are visible; attribute filtering is cosmetic, not a security boundary | Mitigated |
| T02.D | Denial of Service | Large PATCH operation lists or deeply nested JSON in POST/PUT payloads could consume excessive server memory and CPU | Authenticated User | DF04, DF05 | No explicit payload size limit or operation count limit at the SCIM layer | Open |
| T02.A | Abuse | Bulk enumeration via the `GET /` endpoint combined with pagination to harvest all user/group data when client has VIEW permissions | Authenticated User | DF04, DF05 | FGAP permission checks and `DEFAULT_MAX_RESULTS` cap on page size; however, repeated pagination allows full enumeration | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Authentication is handled upstream by ScimRealmResourceFactory |
| Repudiation | AdminEventBuilder logs all mutating operations with operation type and resource path |
| Elevation of Privilege | Permission checks delegated to AbstractScimResourceTypeProvider |

---

## UserResourceTypeProvider

**Trust Boundary:** KeycloakServer
**Role:** Manages user lifecycle (CRUD) with UserProfile integration and JPA queries
**Data Flows:** DF04, DF06, DF08, DF12
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T03.T | Tampering | SCIM client with MANAGE permission can modify user attributes that should be immutable or read-only, such as `createdTimestamp` if exposed through schema mappings | Authenticated User | DF04, DF12 | UserProfile validation via `UserProfileContext.SCIM` enforces attribute constraints; the schema controls which attributes are writable | Mitigated |
| T03.I | Information Disclosure | Admin users are returned with reduced attributes (`id`, `userName` only via `createResourceTypeInstance`) but service account users are filtered by `getModel` returning null; inconsistent filtering may leak that a user ID belongs to a service account vs. not existing | Authenticated User | DF04, DF12 | `getModel` returns null for service accounts (treated as not found); however, the distinction between "not found" and "service account" is not distinguishable externally | Mitigated |
| T03.E | Elevation of Privilege | SCIM client with MANAGE permission attempts to modify admin user attributes; `isManageable()` check prevents this, but a bypass in the permission check chain could allow it | Authenticated User | DF04, DF12 | `isManageable(model)` returns false for admin users via `isAdminUser()` check; FGAP permission check is AND-ed with manageability | Open |
| T03.A | Abuse | Mass user creation via repeated POST requests to consume database resources and exhaust user storage quotas | Authenticated User | DF04, DF12 | No explicit user creation rate limit or quota at the SCIM layer; relies on FGAP MANAGE permission requirement | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Authentication handled upstream |
| Repudiation | AdminEventBuilder logs all CRUD operations |
| Denial of Service | Covered under ScimResourceTypeResource (T02.D) and FilterUtils |

---

## GroupResourceTypeProvider

**Trust Boundary:** KeycloakServer
**Role:** Manages group lifecycle (CRUD) with admin group protection and JPA queries
**Data Flows:** DF05, DF07, DF09, DF13
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T04.T | Tampering | Group `update()` method explicitly blocks member management (`"Managing members on updates is not supported"`), but PATCH operations could potentially add/remove members via the schema if not properly validated | Authenticated User | DF05, DF13 | Update rejects member lists; PATCH operations are processed per-schema with `add`/`replace`/`remove`; the GroupCoreModelSchema must enforce member restrictions | Open |
| T04.E | Elevation of Privilege | SCIM client attempts to manage admin groups; `isManageable()` returns false for admin groups, but `getModel()` filters only `REALM` type groups — non-REALM groups return null, potentially hiding organization groups from SCIM | Authenticated User | DF05, DF13 | `isManageable()` + `isAdminGroup()` check prevents modification; `getModel` returns null for non-REALM groups (returns null, not an error) | Mitigated |
| T04.A | Abuse | SCIM client creates many groups to exhaust realm group limits or pollute the group namespace, affecting admin console usability and query performance | Authenticated User | DF05, DF13 | No explicit group creation quota at the SCIM layer; FGAP MANAGE permission is required | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Authentication handled upstream |
| Repudiation | AdminEventBuilder logs all group operations |
| Information Disclosure | Admin groups return only `id` and `displayName`; non-REALM groups are filtered out entirely |
| Denial of Service | Covered under ScimResourceTypeResource (T02.D) |

---

## AbstractScimResourceTypeProvider

**Trust Boundary:** KeycloakServer
**Role:** Base provider enforcing FGAP permission checks for all SCIM CRUD operations
**Data Flows:** DF06, DF07
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T05.I | Information Disclosure | The `getAll()` method calls `get()` per model, which throws `ForbiddenException` for unauthorized items; these are caught and filtered to null, but the total count from `count()` may include items the client cannot view, revealing the existence of hidden resources | Authenticated User | DF06, DF07 | `getAll()` filters nulls from `ForbiddenException`; however, `count()` is called separately and may not apply the same per-item permission filtering | Open |
| T05.E | Elevation of Privilege | The `canQuery()` method checks for either QUERY or VIEW permission; if QUERY is a weaker permission than VIEW, a client with only QUERY could enumerate resource IDs without VIEW access, then use those IDs with other APIs | Authenticated User | DF06, DF07 | FGAP schema defines QUERY and VIEW as separate scopes; the fallback `get()` call within `getAll()` still checks VIEW permission per item | Mitigated |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | No authentication logic; delegates to upstream components |
| Tampering | Permission enforcement only; data modification handled by subclass providers |
| Repudiation | No direct audit logging; handled by ScimResourceTypeResource |
| Denial of Service | No resource-intensive operations at this layer |
| Abuse | No business logic beyond permission gating |

---

## FilterUtils

**Trust Boundary:** KeycloakServer
**Role:** ANTLR4-based SCIM filter parser; validates syntax and extracts comparison values
**Data Flows:** DF08, DF09, DF10
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T06.D | Denial of Service | Maliciously complex SCIM filter expressions with deep nesting or many OR/AND clauses could cause ANTLR parser to consume excessive CPU/memory (algorithmic complexity attack) | Authenticated User | DF08, DF09 | ANTLR4 uses adaptive LL(*) parsing; no explicit depth or complexity limit on filter expressions | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | No authentication logic |
| Tampering | Read-only parsing; does not modify data |
| Repudiation | No audit-relevant operations |
| Information Disclosure | Parser errors are returned as controlled `ScimFilterException` messages |
| Elevation of Privilege | No authorization decisions made |
| Abuse | Parser is a utility with no business logic to misuse |

---

## ScimJPAPredicateEvaluator

**Trust Boundary:** KeycloakServer
**Role:** Converts SCIM filter AST into JPA criteria predicates by visiting the parse tree
**Data Flows:** DF10, DF11
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T07.D | Denial of Service | Filters with many OR branches can lead to large JPA predicate trees that generate complex SQL, potentially causing slow database queries or query planner overload | Authenticated User | DF10, DF11 | No limit on the number of OR/AND branches in the predicate tree; the evaluator builds the full predicate before execution | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | No authentication logic |
| Tampering | Translates parsed AST; does not accept raw user input directly |
| Repudiation | No audit-relevant operations |
| Information Disclosure | Unknown attributes return `unsupported` result (empty set), not error details |
| Elevation of Privilege | No authorization decisions; realm and auth filters are applied by providers |
| Abuse | Utility component with no business logic |

---

## ScimJPAPredicateProvider

**Trust Boundary:** KeycloakServer
**Role:** Builds individual JPA predicates for filter operators; handles SQL LIKE escaping and type normalization
**Data Flows:** DF11, DF14
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T08.T | Tampering | SCIM filter values injected into JPA criteria predicates; if the `escapeLike()` method has gaps, SQL LIKE wildcards could be injected to alter query semantics | Authenticated User | DF14 | `escapeLike()` properly escapes `%`, `_`, and `\` with backslash escaping and uses JPA `CriteriaBuilder.like()` with escape character; JPA parameterized queries prevent SQL injection | Mitigated |
| T08.I | Information Disclosure | Case-insensitive filtering with `cb.lower()` applied to string attributes could allow an attacker to confirm the existence of values by testing filter responses, enabling enumeration of attribute values | Authenticated User | DF14 | Client must have QUERY or VIEW permission; attribute resolution returns null for unknown attributes (returns empty set, not an error); case-insensitive matching is per RFC 7644 spec | Mitigated |
| T08.D | Denial of Service | LIKE queries with leading wildcards (from `co` — contains operator) cause full table scans on large user/group tables, especially for custom attributes stored in the `attributes` join table | Authenticated User | DF14 | The `co` operator generates `LIKE '%value%'` which cannot use indexes; no restriction on which operators can be used with which attributes | Open |

#### Tier 3 — Defense-in-Depth

*No Tier 3 threats identified.*

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | No authentication logic |
| Repudiation | No audit-relevant operations |
| Elevation of Privilege | Realm and authorization predicates are applied by providers, not by this component |
| Abuse | Utility component with no business logic |

---

## KeycloakDatabase

**Trust Boundary:** DataLayer
**Role:** Relational database storing users, groups, attributes, and realm configuration
**Data Flows:** DF12, DF13, DF14
**Pod Co-location:** N/A

### STRIDE-A Analysis

#### Tier 1 — Direct Exposure (No Prerequisites)

*No Tier 1 threats identified.*

#### Tier 2 — Conditional Risk

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T09.I | Information Disclosure | SCIM-managed user attributes (including enterprise extension attributes like department, manager, organization) are stored in the same database as other Keycloak data; a database compromise exposes all SCIM-managed identity data | Internal Network | DF12, DF13, DF14 | Keycloak relies on database-level encryption at rest (TDE) and transport encryption (TLS); no SCIM-specific encryption of attribute values | Platform |

#### Tier 3 — Defense-in-Depth

| ID | Category | Threat | Prerequisites | Affected Flow | Mitigation | Status |
|----|----------|--------|---------------|---------------|------------|--------|
| T09.D | Denial of Service | Complex SCIM filter queries with joins against the custom attributes table and leading-wildcard LIKE patterns could cause database performance degradation or lock contention on large datasets | Internal Network + Authenticated User | DF14 | JPA criteria queries are generated from validated filter expressions; `distinct(true)` and `orderBy` are applied; however no query timeout or result limit at the database query level beyond `DEFAULT_MAX_RESULTS` pagination | Open |

#### Categories Not Applicable

| Category | Justification |
|----------|---------------|
| Spoofing | Database authentication is handled by Keycloak's JPA connection configuration |
| Tampering | All data modifications go through JPA/Hibernate with transaction management |
| Repudiation | AdminEventBuilder in the SCIM layer logs all mutations before they reach the database |
| Elevation of Privilege | Database access is controlled by Keycloak's connection pool with a single service account |
| Abuse | No direct user interaction with the database |
