# Threat Model

## Data Flow Diagram

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'background': '#ffffff', 'primaryColor': '#ffffff', 'lineColor': '#666666' }}}%%
flowchart LR
    classDef process fill:#6baed6,stroke:#2171b5,stroke-width:2px,color:#000000
    classDef external fill:#fdae61,stroke:#d94701,stroke-width:2px,color:#000000
    classDef datastore fill:#74c476,stroke:#238b45,stroke-width:2px,color:#000000

    ScimClient["ScimClient"]:::external
    KeycloakAuthServer["KeycloakAuthServer"]:::external

    subgraph KeycloakServer["Keycloak Server"]
        ScimRealmResourceFactory(("ScimRealmResourceFactory")):::process
        ScimResourceTypeResource(("ScimResourceTypeResource")):::process
        UserResourceTypeProvider(("UserResourceTypeProvider")):::process
        GroupResourceTypeProvider(("GroupResourceTypeProvider")):::process
        AbstractScimResourceTypeProvider(("AbstractScimResourceTypeProvider")):::process
        FilterUtils(("FilterUtils")):::process
        ScimJPAPredicateEvaluator(("ScimJPAPredicateEvaluator")):::process
        ScimJPAPredicateProvider(("ScimJPAPredicateProvider")):::process
    end

    subgraph DataLayer["Data Layer"]
        KeycloakDatabase[("KeycloakDatabase")]:::datastore
    end

    ScimClient <-->|"DF01: SCIM API requests (HTTPS)"| ScimRealmResourceFactory
    ScimClient <-->|"DF02: OAuth2 token request"| KeycloakAuthServer
    ScimRealmResourceFactory -->|"DF03: Dispatches to resource"| ScimResourceTypeResource
    ScimResourceTypeResource -->|"DF04: User CRUD operations"| UserResourceTypeProvider
    ScimResourceTypeResource -->|"DF05: Group CRUD operations"| GroupResourceTypeProvider
    UserResourceTypeProvider -->|"DF06: Permission checks"| AbstractScimResourceTypeProvider
    GroupResourceTypeProvider -->|"DF07: Permission checks"| AbstractScimResourceTypeProvider
    UserResourceTypeProvider -->|"DF08: Filter parsing"| FilterUtils
    GroupResourceTypeProvider -->|"DF09: Filter parsing"| FilterUtils
    FilterUtils -->|"DF10: AST to JPA"| ScimJPAPredicateEvaluator
    ScimJPAPredicateEvaluator -->|"DF11: Predicate building"| ScimJPAPredicateProvider
    UserResourceTypeProvider <-->|"DF12: User JPA queries"| KeycloakDatabase
    GroupResourceTypeProvider <-->|"DF13: Group JPA queries"| KeycloakDatabase
    ScimJPAPredicateProvider <-->|"DF14: Filter JPA queries"| KeycloakDatabase

    style KeycloakServer fill:none,stroke:#e31a1c,stroke-width:3px,stroke-dasharray: 5 5
    style DataLayer fill:none,stroke:#e31a1c,stroke-width:3px,stroke-dasharray: 5 5

    linkStyle default stroke:#666666,stroke-width:2px
```

## Element Table

| Element | Type | TMT Category | Description | Trust Boundary |
|---------|------|--------------|-------------|----------------|
| ScimRealmResourceFactory | Process | SE.P.TMCore.WebSvc | Entry point; validates bearer tokens, audience, public client rejection | KeycloakServer |
| ScimResourceTypeResource | Process | SE.P.TMCore.WebSvc | JAX-RS CRUD resource for SCIM resource types | KeycloakServer |
| UserResourceTypeProvider | Process | SE.P.TMCore.WebSvc | User lifecycle management with UserProfile integration | KeycloakServer |
| GroupResourceTypeProvider | Process | SE.P.TMCore.WebSvc | Group lifecycle management with admin group protection | KeycloakServer |
| AbstractScimResourceTypeProvider | Process | SE.P.TMCore.WebSvc | Base provider enforcing FGAP permission checks (QUERY/VIEW/MANAGE) | KeycloakServer |
| FilterUtils | Process | SE.P.TMCore.WebApp | ANTLR4-based SCIM filter parser; validates syntax | KeycloakServer |
| ScimJPAPredicateEvaluator | Process | SE.P.TMCore.WebApp | Converts SCIM filter AST into JPA criteria predicates | KeycloakServer |
| ScimJPAPredicateProvider | Process | SE.P.TMCore.WebApp | Builds JPA predicates for individual operators; handles SQL escaping | KeycloakServer |
| KeycloakDatabase | Data Store | SE.DS.TMCore.SQL | Relational database (PostgreSQL/MariaDB/etc.) storing users, groups, attributes | DataLayer |
| ScimClient | External Interactor | SE.EI.TMCore.WebSvc | External SCIM client (identity governance platform) | External |
| KeycloakAuthServer | External Service | SE.EI.TMCore.AuthProvider | Keycloak's OAuth2/OIDC token issuance | External |

## Data Flow Table

| ID | Source | Target | Protocol | Description |
|----|--------|--------|----------|-------------|
| DF01 | ScimClient | ScimRealmResourceFactory | HTTPS | SCIM API CRUD requests with bearer token |
| DF02 | ScimClient | KeycloakAuthServer | HTTPS | OAuth2 token acquisition (client_credentials) |
| DF03 | ScimRealmResourceFactory | ScimResourceTypeResource | Internal | Dispatch to resource type endpoint after auth |
| DF04 | ScimResourceTypeResource | UserResourceTypeProvider | Internal | User CRUD method invocation |
| DF05 | ScimResourceTypeResource | GroupResourceTypeProvider | Internal | Group CRUD method invocation |
| DF06 | UserResourceTypeProvider | AbstractScimResourceTypeProvider | Internal | FGAP permission check delegation |
| DF07 | GroupResourceTypeProvider | AbstractScimResourceTypeProvider | Internal | FGAP permission check delegation |
| DF08 | UserResourceTypeProvider | FilterUtils | Internal | SCIM filter expression parsing |
| DF09 | GroupResourceTypeProvider | FilterUtils | Internal | SCIM filter expression parsing |
| DF10 | FilterUtils | ScimJPAPredicateEvaluator | Internal | Parsed AST for predicate conversion |
| DF11 | ScimJPAPredicateEvaluator | ScimJPAPredicateProvider | Internal | Individual predicate building |
| DF12 | UserResourceTypeProvider | KeycloakDatabase | JDBC | User JPA queries (SELECT/INSERT/UPDATE/DELETE) |
| DF13 | GroupResourceTypeProvider | KeycloakDatabase | JDBC | Group JPA queries (SELECT/INSERT/UPDATE/DELETE) |
| DF14 | ScimJPAPredicateProvider | KeycloakDatabase | JDBC | Filter-based JPA criteria queries |

## Trust Boundary Table

| Boundary | Description | Contains |
|----------|-------------|----------|
| KeycloakServer | Keycloak Quarkus application process | ScimRealmResourceFactory, ScimResourceTypeResource, UserResourceTypeProvider, GroupResourceTypeProvider, AbstractScimResourceTypeProvider, FilterUtils, ScimJPAPredicateEvaluator, ScimJPAPredicateProvider |
| DataLayer | Database tier (separate network segment in production) | KeycloakDatabase |
