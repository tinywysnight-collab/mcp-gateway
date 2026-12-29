# demo-services Specification

## Purpose

Give reviewers a repeatable local example with two independent services, two users and a tool shared by two groups.

## Requirements

### Requirement: Run three independent processes
The Gateway, Orders and Support SHALL run as separate processes with separate working directories, certificates and loopback ports for the local demo. Orders SHALL live under `demos/orders/` and Support under `demos/support/`. Demo records and business logic SHALL stay outside the Gateway.

#### Scenario: E11 Stop one demo
- **WHEN** all three processes run and Orders stops
- **THEN** Support continues to serve permitted ticket requests through the running Gateway
- **AND** after the failed refresh the support group still lists both ticket tools for Alex without the shared order tool

### Requirement: Match the demo interfaces
Each demo SHALL serve its own OpenAPI document, MCP endpoint and matching REST GET routes. It SHALL use the shared `sdk/` authentication, catalog and telemetry modules for discovery and business calls.

#### Scenario: Read the Orders catalog
- **WHEN** the Gateway reads Orders over mTLS
- **THEN** it finds `get_order` with string `orderID` and `list_orders` with empty arguments, paired with `GET /orders/{orderID}` and `GET /orders` under `order.read`

#### Scenario: Read the Support catalog
- **WHEN** the Gateway reads Support over mTLS
- **THEN** it finds `get_ticket` with string `ticketID` and `list_tickets` with empty arguments, paired with `GET /tickets/{ticketID}` and `GET /tickets` under `ticket.read`

### Requirement: Keep demo identities and records separate
The demo SHALL use synthetic data and different locally generated passwords for Alex and Sam. Only salted hashes SHALL enter the Gateway account file. Plaintext credentials SHALL stay out of source control, manifests, service pods and logs.

#### Scenario: Compare sample users
- **GIVEN** Alex is `local/u-17` with both reader roles and Sam is `local/u-23` with only SupportReader
- **WHEN** each user lists tickets and calls the detail tool on both tickets
- **THEN** Alex can read only T8 and Sam can read only T9
- **AND** the sample order owners are Alex for 42 and Sam for 77, with Sam still lacking order permission

#### Scenario: Derive deterministic Entra demo records when enabled
- **WHEN** `autoDemoRecords` is enabled for the configured Entra tenant and an authorized user without a fixed `demoOwners` entry lists and reads records
- **THEN** Orders derives one stable 18-digit order ID and Support derives one stable `T`-prefixed 18-digit ticket ID from the service name, verified tenant ID and user object ID across restarts and login-name changes
- **AND** fixed `demoOwners` entries retain priority, while another user cannot list or read that derived record over REST or MCP
