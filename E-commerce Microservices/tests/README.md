# Automated testing and quality evidence

The xUnit SalesService.Auth.Tests project targets net10.0.

## Verified regression — 2026-12-06

SDK 10.0.404, isolated Linux: 935 declared, executed and passed; zero failures or skips. Five projects compiled with zero warnings and errors. All five projects were audited for direct and transitive NuGet vulnerabilities; none were reported at verification time.

TRX SHA-256: `6F79B2DD154E8ED6ED47A13F605C182C34B824F0A25A24C6C9C82BE421606098`. Original report retained outside Git.

The suite covers credential validation, hash policy, dependency injection, IP normalization, bounded partitions, individual/global quotas, atomic coordination, expiration, concurrency, HTTP responses, protection middleware, JWT and Inventory HTTP client behavior. Included in the total: 14 live Kestrel authentication tests, 10 Inventory client tests and 24 JWT issuer tests.

A separate temporary Gateway harness passed 12 HTTP scenarios before migration; it is not part of the permanent suite and did not use live SQL Server or RabbitMQ.

## Run tests

From the technical project directory:

```powershell
dotnet test tests/SalesService.Auth.Tests/SalesService.Auth.Tests.csproj -c Release --logger "trx;LogFileName=auth-tests.trx"
```

Keep generated artifacts outside version control. Use approved Linux execution if Windows application control blocks test assemblies.

## CI and limitations

GitHub Actions defines builds, tests, dependency auditing and artifact collection. Local validation passed YAML parsing, 8 Bash syntax checks and 2 Python syntax checks. Remote execution remains pending. Test count is not code coverage; database, broker, domain and end-to-end coverage remain incomplete. NuGet results are time-specific and do not cover container or OS vulnerabilities.
