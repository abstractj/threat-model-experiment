# Security Findings

---

## Tier 1 — Direct Exposure (No Prerequisites)

### FIND-01: RequestedAuthnContext Tampering via Unsigned SAML AuthnRequest

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Important |
| CVSS 4.0 | 7.1 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N) |
| CWE | [CWE-345](https://cwe.mitre.org/data/definitions/345.html): Insufficient Verification of Data Authenticity |
| OWASP | A08:2025 – Software/Data Integrity Failures |
| Exploitation Prerequisites | None |
| Exploitability Tier | Tier 1 — Directly exploitable by unauthenticated attacker who can intercept browser redirects |
| Remediation Effort | Low |
| Mitigation Type | Standard Mitigation |
| Component | SamlService |
| Related Threats | [T01.E](2-stride-analysis.md#samlservice) |

#### Description

When a SAML client has signature verification disabled (`saml.client.signature=false`), the `SamlService` processes the `RequestedAuthnContext` element from unsigned AuthnRequests without integrity verification. An attacker positioned to intercept the user's browser redirect (e.g., via a malicious proxy, browser extension, or network MitM) can modify the AuthnRequest to remove or downgrade the `RequestedAuthnContext`, effectively bypassing the SP's step-up authentication requirements. The user would authenticate at a lower LoA level than the SP intended.

#### Evidence

**Prerequisite basis:** SamlService listens on 0.0.0.0:8443 (HTTPS) and the SAML endpoint is publicly accessible without authentication. The signature verification is a per-client configuration.

In `SamlService.java:537-565`, the step-up logic processes `requestAbstractType.getRequestedAuthnContext()` after the general SAML request processing. If client signature verification is disabled via the `saml.client.signature` client attribute, the entire RequestedAuthnContext element is trusted without integrity verification.

In `SamlProtocolFactory.java:194`, the default for `saml.client.signature` is `true` (requires client signature), but this can be changed to `false` per client via Admin API or admin console.

#### Remediation

Enforce signature verification for SAML clients that use step-up authentication. When `STEP_UP_AUTHENTICATION_SAML` is enabled and a client has an ACR-to-LoA map configured, consider requiring `saml.client.signature=true` and logging a warning at startup if signature verification is disabled for such clients.

#### Verification

1. Verify that all SAML clients using step-up authentication have `saml.client.signature=true`
2. Test by sending an unsigned AuthnRequest with a modified RequestedAuthnContext to a client with signature verification enabled — verify it is rejected
3. Check Keycloak startup logs for any warning about step-up clients with disabled signature verification

---

## Tier 2 — Conditional Risk (Authenticated / Single Prerequisite)

### FIND-02: Silent Step-Up Bypass When URI-to-LoA Map Is Missing

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Important |
| CVSS 4.0 | 6.9 (CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N) |
| CWE | [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html): Initialization with Hard-Coded Network Resource Configuration |
| OWASP | A02:2025 – Security Misconfiguration |
| Exploitation Prerequisites | Privileged User |
| Exploitability Tier | Tier 2 — Requires admin misconfiguration |
| Remediation Effort | Medium |
| Mitigation Type | Custom Mitigation |
| Component | AcrUtils |
| Related Threats | [T05.E](2-stride-analysis.md#acrutils) |

#### Description

When the `acr.uri.map` realm attribute is empty or missing AND the SAML client has no client-level `acr.loa.map` attribute, the `AcrUtils.getUriLoaMap()` method returns an empty map. In `SamlService`, the condition `!acrLoaMap.isEmpty()` evaluates to false, causing the entire step-up enforcement block to be silently skipped. The user authenticates at the default LoA level (typically password-only) regardless of what the SP requests in the `RequestedAuthnContext`.

This is a dangerous configuration gap because an admin can correctly configure the step-up authentication flow with LoA conditions, enable the `STEP_UP_AUTHENTICATION_SAML` feature, but forget to configure the SAML-specific URI mapping — resulting in no step-up enforcement for SAML clients while OIDC clients work correctly.

#### Evidence

**Prerequisite basis:** RealmConfig is accessed via Admin API which requires Privileged User (realm-admin role).

`AcrUtils.java:151-164` — `getUriLoaMap` method:
```java
public static Map<String, Integer> getUriLoaMap(ClientModel client) {
    Map<String, Integer> result = getAcrLoaMapForClientOnly(client);
    if (!result.isEmpty()) {
        return result;
    }
    Map<String, Integer> acrLoaMap = getAcrLoaMap(client.getRealm());
    Map<String, String> acrUriMap = getAcrUriMap(client.getRealm());
    return acrLoaMap.entrySet().stream()
            .filter(e -> acrUriMap.containsKey(e.getKey()))
            .collect(Collectors.toMap(e -> acrUriMap.get(e.getKey()), Map.Entry::getValue));
}
```
When `acrUriMap` is empty (no `acr.uri.map` attribute), the filter eliminates all entries, producing an empty result.

`SamlService.java:541` — `if (!acrLoaMap.isEmpty())` — silently skips step-up when map is empty.

#### Remediation

1. Add a startup validation check: when `STEP_UP_AUTHENTICATION_SAML` is enabled, verify that all realms with step-up authentication flows configured also have the `acr.uri.map` attribute set. Log a WARN-level message if the URI map is missing.
2. Consider adding an Admin API validation that prevents enabling step-up SAML without configuring the URI map.
3. Add documentation noting that SAML step-up requires both `acr.loa.map` AND `acr.uri.map` realm attributes.

#### Verification

1. Configure step-up authentication flow with LoA conditions
2. Set `acr.loa.map` but leave `acr.uri.map` empty
3. Send a SAML AuthnRequest with RequestedAuthnContext — verify that step-up is NOT enforced (user only sees password form)
4. Set `acr.uri.map` and verify step-up IS enforced

---

### FIND-03: LoA Mismatch Produces Successful Response Without AuthnContextClassRef

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 5.3 (CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N) |
| CWE | [CWE-754](https://cwe.mitre.org/data/definitions/754.html): Improper Check for Unusual or Exceptional Conditions |
| OWASP | A07:2025 – Authentication Failures |
| Exploitation Prerequisites | Privileged User |
| Exploitability Tier | Tier 2 — Requires admin misconfiguration of LoA levels |
| Remediation Effort | Low |
| Mitigation Type | Custom Mitigation |
| Component | AuthnContextClassRefMapper |
| Related Threats | [T03.T](2-stride-analysis.md#authncontextclassrefmapper) |

#### Description

In `AuthnContextClassRefMapper.transformLoginResponse()`, when the achieved LoA level does not match the requested ACR value's mapped level (due to misconfiguration between the LoA levels in the authentication flow and the ACR-to-LoA map), the mapper sets `acrValue` to null and omits the `AuthnContextClassRef` element from the SAML response. The SAML response still has `Status=Success`, which means the SP receives a successful authentication response without the `AuthnContextClassRef` it requested. SPs that do not strictly validate the `AuthnContextClassRef` in responses would accept authentication at any LoA level.

#### Evidence

**Prerequisite basis:** Requires admin misconfiguration (Privileged User) — LoA levels in the authentication flow must not match the ACR-to-LoA mapping values.

`AuthnContextClassRefMapper.java:100-107`:
```java
Integer requestedLevel = acrLoaMap.get(acrValue);
if (requestedLevel == null || requestedLevel != loa) {
    logger.warnf("Requested level '%s' (%d) was not reached after authentication flow, current level %d",
            acrValue, requestedLevel, loa);
    acrValue = null;
}
```
When `acrValue` becomes null, `createUri(acrValue)` returns null, and the mapper returns the response unchanged (no AuthnContextClassRef added).

#### Remediation

When the achieved LoA does not match the requested level, consider returning a SAML error response (`Responder/NoAuthnContext`) instead of a successful response without the ClassRef. Alternatively, include the ClassRef corresponding to the actually achieved LoA level (not the requested one) so the SP can make an informed decision.

#### Verification

1. Configure ACR-to-LoA map with values that don't align with the authentication flow LoA conditions (e.g., map says LoA=2 but flow only achieves LoA=1 for the same ClassRef)
2. Send a SAML AuthnRequest with the mismatched ClassRef
3. Verify the response has `Status=Success` but no `AuthnContextClassRef` element
4. After fix, verify either an error response is returned or the actual achieved ClassRef is included

---

### FIND-04: Missing Audit Events for Step-Up Authentication Decisions

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-778](https://cwe.mitre.org/data/definitions/778.html): Insufficient Logging |
| OWASP | A09:2025 – Security Logging & Alerting Failures |
| Exploitation Prerequisites | Authenticated User |
| Exploitability Tier | Tier 2 — Affects audit capability for authenticated sessions |
| Remediation Effort | Medium |
| Mitigation Type | Custom Mitigation |
| Component | SamlService |
| Related Threats | [T01.R](2-stride-analysis.md#samlservice) |

#### Description

The step-up authentication SAML feature uses `logger.tracef` and `logger.debug` for all its operational logging, but does not emit structured Keycloak events for critical step-up decisions. Events such as "step-up LoA enforced", "LoA level achieved", "LoA comparison type applied", "requested LoA not reached" are not recorded in the Keycloak event log. This makes it difficult to audit step-up authentication behavior, detect misuse, or troubleshoot LoA enforcement issues in production where TRACE logging is disabled.

#### Evidence

**Prerequisite basis:** The SAML endpoint is publicly accessible. Audit events affect all authenticated sessions.

`SamlService.java:559` — `logger.tracef("SAML step-up authentication set to force using context '%s'", acrValue)` — TRACE level only.

`AuthnContextClassRefMapper.java:89` — `logger.tracef("Current level of authentication %d, requested level %s", loa, acrValue)` — TRACE level only.

`AuthnContextClassRefMapper.java:103` — `logger.warnf("Requested level '%s' (%d) was not reached...")` — WARN level, but not a structured event.

Keycloak's event system (`event.detail()`, `event.error()`) is used for the error case at `SamlService.java:550-551` but not for successful step-up enforcement.

#### Remediation

Add structured Keycloak events for step-up authentication SAML decisions:
1. `STEP_UP_LOA_ENFORCED` — when LoA is forced for a SAML request (include requested LoA, comparison type, selected ACR value)
2. `STEP_UP_LOA_ACHIEVED` — when authentication achieves the required LoA level
3. `STEP_UP_LOA_MISMATCH` — when the achieved LoA doesn't match the requested level (currently only a log warning)

#### Verification

1. Enable SAML step-up authentication and perform a step-up login
2. Check Keycloak event log for step-up-specific events
3. Verify events include LoA level, comparison type, and ACR value details

---

### FIND-05: Invalid Minimum ACR Value Silently Disables Minimum LoA Enforcement

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 5.3 (CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N) |
| CWE | [CWE-20](https://cwe.mitre.org/data/definitions/20.html): Improper Input Validation |
| OWASP | A02:2025 – Security Misconfiguration |
| Exploitation Prerequisites | Privileged User |
| Exploitability Tier | Tier 2 — Requires admin setting invalid minimum ACR value |
| Remediation Effort | Low |
| Mitigation Type | Custom Mitigation |
| Component | RealmConfig |
| Related Threats | [T08.E](2-stride-analysis.md#realmconfig) |

#### Description

The `minimum_acr_value` client attribute is not validated against the `acr.loa.map` or `acr.uri.map`. If an admin sets the minimum ACR value to a string that is not present in the LoA map, `AcrUtils.getMinimumAcrValue(client)` returns the invalid value, but `acrLoaMap.get(minLoa)` in `SamlProtocolUtils.getSelectedLoA()` returns null, causing `minLevel` to be null and the fallback to `Integer.MIN_VALUE`. With `minLevel = Integer.MIN_VALUE`, the minimum enforcement is effectively disabled because any configured LoA level is greater than `Integer.MIN_VALUE`.

#### Evidence

**Prerequisite basis:** Requires Privileged User to set the minimum ACR value via Admin API.

`SamlProtocolUtils.java:413-421`:
```java
public static String getSelectedLoA(RequestedAuthnContextType requestedAuthnContext, Map<String, Integer> acrLoaMap, String minLoa) {
    Integer minLevel = minLoa != null ? acrLoaMap.get(minLoa) : null;
    return requestedAuthnContext.getAuthnContextClassRef().stream()
            .map(current -> checkLoa(requestedAuthnContext.getComparison(), current, acrLoaMap,
                    minLoa, minLevel != null ? minLevel : Integer.MIN_VALUE))
            ...
}
```

When `minLoa` is set to a value not in `acrLoaMap`, `minLevel` becomes null, then `Integer.MIN_VALUE`, making the minimum check ineffective.

#### Remediation

Add validation in the Admin API (or at the `AcrUtils` level) that verifies the `minimum_acr_value` exists in the client's or realm's ACR-to-LoA map. Return a validation error if the minimum ACR value is not mapped to a LoA level.

#### Verification

1. Set `minimum_acr_value` to a value not in the `acr.loa.map` (e.g., "nonexistent_level")
2. Send a SAML AuthnRequest with a low-level AuthnContextClassRef
3. Verify the minimum enforcement is bypassed (user authenticates at the low level)
4. After fix, verify that setting an invalid minimum ACR value is rejected by the Admin API

---

## Tier 3 — Defense-in-Depth (Prior Compromise / Host Access)

### FIND-06: Malformed ACR Map JSON Silently Disables Step-Up

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 4.5 (CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-755](https://cwe.mitre.org/data/definitions/755.html): Improper Handling of Exceptional Conditions |
| OWASP | A10:2025 – Mishandling of Exceptional Conditions |
| Exploitation Prerequisites | Admin Credentials |
| Exploitability Tier | Tier 3 — Requires admin credentials to modify realm attributes |
| Remediation Effort | Low |
| Mitigation Type | Standard Mitigation |
| Component | AcrUtils |
| Related Threats | [T05.T](2-stride-analysis.md#acrutils) |

#### Description

The `AcrUtils.parseAcrLoaMap()` and `parseAcrUriMap()` methods catch `IOException` during JSON deserialization and return empty maps. If an admin (or a database corruption event) introduces malformed JSON into the `acr.loa.map` or `acr.uri.map` realm/client attributes, the parsing silently fails and returns an empty map. This cascades through `getUriLoaMap()` to produce an empty map in `SamlService`, which silently skips all step-up enforcement.

#### Evidence

**Prerequisite basis:** Requires Admin Credentials to modify realm attributes via Admin API or direct database access.

`AcrUtils.java:179-181`:
```java
public static Map<String, Integer> parseAcrLoaMap(String map) throws IOException {
    return JsonSerialization.readValue(map, new TypeReference<Map<String, Integer>>() {});
}
```

`AcrUtils.java:191-199` — `getAcrLoaMap(RealmModel realm)`:
```java
try {
    return parseAcrLoaMap(map);
} catch (IOException e) {
    LOGGER.warnf("Invalid realm configuration (ACR-LOA map). Details: %s", e.getMessage());
    return Collections.emptyMap();
}
```

#### Remediation

1. Add JSON schema validation in the Admin API when writing `acr.loa.map` and `acr.uri.map` attributes — reject malformed JSON before persisting.
2. Consider a health check that validates ACR map configuration integrity on startup.
3. When JSON parsing fails at runtime, consider throwing a more visible error rather than silently returning an empty map.

#### Verification

1. Set `acr.loa.map` to malformed JSON (e.g., `{invalid}`)
2. Verify that Keycloak logs a WARN message
3. Send a SAML AuthnRequest with RequestedAuthnContext — verify step-up is bypassed
4. After fix, verify that the Admin API rejects malformed JSON

---

### FIND-07: Invalid URI ACR Values Silently Omit AuthnContextClassRef from Response

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Low |
| CVSS 4.0 | 3.4 (CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N) |
| CWE | [CWE-20](https://cwe.mitre.org/data/definitions/20.html): Improper Input Validation |
| OWASP | A02:2025 – Security Misconfiguration |
| Exploitation Prerequisites | Admin Credentials |
| Exploitability Tier | Tier 3 — Requires admin credentials to configure invalid URI values |
| Remediation Effort | Low |
| Mitigation Type | Custom Mitigation |
| Component | AuthnContextClassRefMapper |
| Related Threats | [T03.E](2-stride-analysis.md#authncontextclassrefmapper) |

#### Description

The `AuthnContextClassRefMapper.createUri()` method catches `URISyntaxException` and silently returns null when an ACR value in the LoA map is not a valid URI. This commonly happens when OIDC-style ACR names (e.g., plain strings like "gold", "silver") are used in the SAML ACR-to-LoA map instead of proper SAML URIs (e.g., `urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport`). The result is a SAML response with `Status=Success` but no `AuthnContextClassRef` element, which may cause the SP to reject the response or accept it without LoA verification.

#### Evidence

**Prerequisite basis:** Requires Admin Credentials to configure ACR-to-LoA or ACR-to-URI map values.

`AuthnContextClassRefMapper.java:136-147`:
```java
private URI createUri(String acrValue) {
    if (acrValue == null) {
        return null;
    }
    try {
        return new URI(acrValue);
    } catch (URISyntaxException e) {
        logger.warnf("Invalid URI syntax for AuthnContextClassRef in the Level of Authentication '%s'", acrValue);
        return null;
    }
}
```

Test coverage in `LevelOfAssuranceFlowSamlTest.invalidAuthnContextClassRefUri()` confirms this behavior — invalid URI values produce "unspecified" AuthnContextClassRef responses.

#### Remediation

Add URI syntax validation when writing `acr.loa.map` and `acr.uri.map` attributes via the Admin API. Ensure that all values intended for SAML AuthnContextClassRef are valid URIs at configuration time rather than failing silently at response time.

#### Verification

1. Configure `acr.loa.map` with a non-URI value (e.g., `"invalid uri": 1`)
2. Send a SAML AuthnRequest — verify the response has `unspecified` or no AuthnContextClassRef
3. After fix, verify the Admin API rejects non-URI values for SAML-targeted ACR maps

---

### FIND-08: Session Note Tampering Can Forge LoA Claims in SAML Response

| Attribute | Value |
|-----------|-------|
| SDL Bugbar Severity | Moderate |
| CVSS 4.0 | 5.6 (CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N) |
| CWE | [CWE-472](https://cwe.mitre.org/data/definitions/472.html): External Control of Assumed-Immutable Web Parameter |
| OWASP | A01:2025 – Broken Access Control |
| Exploitation Prerequisites | Host/OS Access |
| Exploitability Tier | Tier 3 — Requires host access to Infinispan/session storage |
| Remediation Effort | High |
| Mitigation Type | Standard Mitigation |
| Component | AuthenticationSession |
| Related Threats | [T04.T](2-stride-analysis.md#acrstore), [T07.T](2-stride-analysis.md#authenticationsession), [T07.E](2-stride-analysis.md#authenticationsession) |

#### Description

The step-up authentication state is stored as plain string values in authentication session notes (`FORCE_LEVEL_OF_AUTHENTICATION`, `REQUESTED_LEVEL_OF_AUTHENTICATION`, `SAML_AUTHN_CONTEXT_CLASS_REF`, `LOA_MAP`). These values are not integrity-protected within the session. An attacker who gains access to the Infinispan cache (via JMX, hot rod protocol, or host access) could modify these notes to forge a higher LoA claim, causing the `AuthnContextClassRefMapper` to include a false `AuthnContextClassRef` URI in the SAML response. The SP would then trust the forged LoA level.

#### Evidence

**Prerequisite basis:** Requires Host/OS Access to reach Infinispan cache (JMX port or Hot Rod protocol are not externally exposed by default).

`AcrStore.java:64-66` — Force flag stored as plain string:
```java
public boolean isLevelOfAuthenticationForced() {
    return Boolean.parseBoolean(authSession.getClientNote(Constants.FORCE_LEVEL_OF_AUTHENTICATION));
}
```

`SamlService.java:560-562` — ACR value and LoA level stored as plain strings:
```java
authSession.setClientNote(Constants.FORCE_LEVEL_OF_AUTHENTICATION, "true");
authSession.setClientNote(SamlProtocol.SAML_AUTHN_CONTEXT_CLASS_REF, acrValue);
authSession.setClientNote(Constants.REQUESTED_LEVEL_OF_AUTHENTICATION, String.valueOf(acrLoaMap.get(acrValue)));
```

#### Remediation

1. Enable Infinispan encryption for session data in production deployments
2. Restrict Infinispan JMX and Hot Rod protocol access via firewall rules and authentication
3. Consider adding an HMAC-based integrity check on LoA-related session notes to detect tampering

#### Verification

1. Verify Infinispan is configured with authentication and encryption in production
2. Verify JMX and Hot Rod ports are not externally accessible
3. Attempt to modify session notes via JMX — verify access is denied without proper credentials

---

## Threat Coverage Verification

| Threat ID | Finding ID | Status |
|-----------|------------|--------|
| T01.D | — | 🔄 Mitigated by Platform |
| T01.E | FIND-01 | ✅ Covered (FIND-01) |
| T01.S | FIND-01 | ✅ Covered (FIND-01) |
| T01.T | — | 🔄 Mitigated by Platform |
| T01.R | FIND-04 | ✅ Covered (FIND-04) |
| T01.I | — | 🔄 Mitigated by Platform |
| T01.E2 | — | 🔄 Mitigated by Platform |
| T01.A | — | 🔄 Mitigated by Platform |
| T02.T | FIND-01 | ✅ Covered (FIND-01) |
| T02.E | — | 🔄 Mitigated by Platform |
| T02.D | — | 🔄 Mitigated by Platform |
| T02.A | FIND-03 | ✅ Covered (FIND-03) |
| T03.T | FIND-03 | ✅ Covered (FIND-03) |
| T03.I | — | 🔄 Mitigated by Platform |
| T03.E | FIND-07 | ✅ Covered (FIND-07) |
| T04.T | FIND-08 | ✅ Covered (FIND-08) |
| T04.I | — | 🔄 Mitigated by Platform |
| T04.E | FIND-08 | ✅ Covered (FIND-08) |
| T05.E | FIND-02 | ✅ Covered (FIND-02) |
| T05.T | FIND-06 | ✅ Covered (FIND-06) |
| T05.A | FIND-05 | ✅ Covered (FIND-05) |
| T06.E | FIND-06 | ✅ Covered (FIND-06) |
| T07.T | FIND-08 | ✅ Covered (FIND-08) |
| T07.I | — | 🔄 Mitigated by Platform |
| T07.E | FIND-08 | ✅ Covered (FIND-08) |
| T08.T | FIND-02 | ✅ Covered (FIND-02) |
| T08.E | FIND-05 | ✅ Covered (FIND-05) |
| T08.A | FIND-02 | ✅ Covered (FIND-02) |
