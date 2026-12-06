# E-commerce Microservices

A backend engineering portfolio project demonstrating inventory, sales, API routing, authentication and asynchronous messaging with C# and .NET 10 LTS.

```mermaid
flowchart LR
    Client --> Gateway[YARP Gateway]
    Gateway --> Inventory
    Gateway --> Sales
    Sales --> Inventory
    Sales -. Events .-> RabbitMQ
    RabbitMQ -. Events .-> Inventory
    Inventory --> SQL[(SQL Server)]
    Sales --> SQL
```

## Engineering highlights

- Five projects migrated to .NET 10 LTS.
- Externalized credentials, Identity V3 password verification and hardened JWT validation.
- Bounded authentication quotas and concurrent password verification controls.
- Authenticated internal HTTP communication and loopback-only Gateway publication.
- GitHub Actions workflow for builds, tests and dependency audits.

## Quality evidence

On 2026-12-06, an isolated Linux regression using SDK 10.0.404 passed **935/935 tests**. Five projects compiled with zero warnings or errors. NuGet reported no known vulnerabilities across the five projects at verification time. A separate Gateway harness passed 12 HTTP scenarios before migration. CI YAML and embedded scripts were validated locally; remote execution is pending.

## Getting started

See the [technical guide](E-commerce%20Microservices/README.md), [test documentation](E-commerce%20Microservices/tests/README.md) and [password hash utility](E-commerce%20Microservices/tools/PasswordHashGenerator/README.md).

## Scope and limitations

This is an educational portfolio implementation, not a production-ready platform. Full SQL Server and RabbitMQ integration, broader domain tests, distributed rate limiting, trusted proxy configuration and production deployment controls remain pending. Current-file sanitization does not erase Git history; rotate or revoke any previously exposed real or reused credentials.

## Author

**Wildson Ricardo** — Computer Engineering student focused on backend engineering and distributed systems.

[GitHub](https://github.com/Wricardo81) · [LinkedIn](https://www.linkedin.com/in/wildson-ricardo/)
