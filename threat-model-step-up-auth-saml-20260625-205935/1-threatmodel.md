# Threat Model

## Data Flow Diagram

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'background': '#ffffff', 'primaryColor': '#ffffff', 'lineColor': '#666666' }}}%%
flowchart LR
    classDef process fill:#6baed6,stroke:#2171b5,stroke-width:2px,color:#000000
    classDef external fill:#fdae61,stroke:#d94701,stroke-width:2px,color:#000000
    classDef datastore fill:#74c476,stroke:#238b45,stroke-width:2px,color:#000000
    linkStyle default stroke:#666666,stroke-width:2px

    SP["SAML Service Provider"]:::external
    User["End User"]:::external

    subgraph KeycloakServer["Keycloak Server"]
        SamlService(("SamlService")):::process
        SamlProtocolUtils(("SamlProtocolUtils")):::process
        AuthnContextClassRefMapper(("AuthnContextClassRefMapper")):::process
        AcrStore(("AcrStore")):::process
        AcrUtils(("AcrUtils")):::process
        LoAUtil(("LoAUtil")):::process
    end

    subgraph DataLayer["Data Layer"]
        AuthenticationSession[("AuthenticationSession")]:::datastore
        RealmConfig[("RealmConfig")]:::datastore
    end

    SP <-->|"DF01: SAML AuthnRequest/Response (HTTPS)"| SamlService
    User <-->|"DF02: Authentication credentials (HTTPS)"| SamlService
    SamlService <-->|"DF03: LoA validation"| SamlProtocolUtils
    SamlService <-->|"DF04: Session state read/write"| AcrStore
    SamlService <-->|"DF05: ACR mapping lookup"| AcrUtils
    SamlService -->|"DF06: Response transformation"| AuthnContextClassRefMapper
    AuthnContextClassRefMapper <-->|"DF07: Current LoA lookup"| LoAUtil
    AuthnContextClassRefMapper <-->|"DF08: URI-LoA mapping"| AcrUtils
    AcrStore <-->|"DF09: Session notes CRUD"| AuthenticationSession
    AcrUtils <-->|"DF10: Config read"| RealmConfig
    LoAUtil <-->|"DF11: Flow config read"| RealmConfig

    style KeycloakServer fill:none,stroke:#e31a1c,stroke-width:3px,stroke-dasharray: 5 5
    style DataLayer fill:none,stroke:#e31a1c,stroke-width:3px,stroke-dasharray: 5 5
```

## Element Table

| Element | Type | TMT Category | Description | Trust Boundary |
|---------|------|--------------|-------------|----------------|
| SAML Service Provider | External Interactor | SE.EI.TMCore.WebSvc | SAML SP sending AuthnRequests with RequestedAuthnContext | External |
| End User | External Interactor | SE.EI.TMCore.User | User authenticating through the step-up flow | External |
| SamlService | Process | SE.P.TMCore.WebSvc | SAML protocol endpoint processing AuthnRequests and enforcing LoA | Keycloak Server |
| SamlProtocolUtils | Process | SE.P.TMCore.WebSvc | Validates and selects LoA from RequestedAuthnContext comparison types | Keycloak Server |
| AuthnContextClassRefMapper | Process | SE.P.TMCore.WebSvc | Protocol mapper adding AuthnContextClassRef to SAML response assertions | Keycloak Server |
| AcrStore | Process | SE.P.TMCore.WebSvc | CRUD operations for step-up authentication state in auth sessions | Keycloak Server |
| AcrUtils | Process | SE.P.TMCore.WebSvc | Resolves ACR-to-LoA and URI-to-LoA mappings from client/realm config | Keycloak Server |
| LoAUtil | Process | SE.P.TMCore.WebSvc | Reads LoA configuration from browser authentication flow conditions | Keycloak Server |
| AuthenticationSession | Data Store | SE.DS.TMCore.Cache | In-memory/Infinispan session storage for authentication state | Data Layer |
| RealmConfig | Data Store | SE.DS.TMCore.SQL | JPA-backed realm and client attribute storage | Data Layer |

## Data Flow Table

| ID | Source | Target | Protocol | Description |
|----|--------|--------|----------|-------------|
| DF01 | SAML Service Provider | SamlService | SAML/HTTPS | SAML AuthnRequest with RequestedAuthnContext and Response with AuthnContextClassRef |
| DF02 | End User | SamlService | HTTPS | User credentials (password, OTP) during step-up authentication |
| DF03 | SamlService | SamlProtocolUtils | Internal | LoA validation — selects appropriate LoA from RequestedAuthnContext |
| DF04 | SamlService | AcrStore | Internal | Reads/writes step-up state (forced LoA, requested level) in session |
| DF05 | SamlService | AcrUtils | Internal | Looks up URI-to-LoA and ACR-to-LoA mappings for the client |
| DF06 | SamlService | AuthnContextClassRefMapper | Internal | Invokes response mapper to add AuthnContextClassRef to assertion |
| DF07 | AuthnContextClassRefMapper | LoAUtil | Internal | Gets current authenticated LoA level from client session |
| DF08 | AuthnContextClassRefMapper | AcrUtils | Internal | Gets URI-LoA mapping to resolve ClassRef URI for response |
| DF09 | AcrStore | AuthenticationSession | Internal | CRUD on session notes (LoA map, requested level, force flag) |
| DF10 | AcrUtils | RealmConfig | Internal | Reads acr.loa.map, acr.uri.map, minimum_acr_value from realm/client attributes |
| DF11 | LoAUtil | RealmConfig | Internal | Reads ConditionalLoaAuthenticator config from authentication flow |

## Trust Boundary Table

| Boundary | Description | Contains |
|----------|-------------|----------|
| Keycloak Server | The Keycloak server process handling SAML protocol requests | SamlService, SamlProtocolUtils, AuthnContextClassRefMapper, AcrStore, AcrUtils, LoAUtil |
| Data Layer | Persistent and cached data stores for session and configuration | AuthenticationSession, RealmConfig |
