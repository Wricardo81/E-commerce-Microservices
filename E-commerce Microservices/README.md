# Microserviços .NET — E-commerce (Estoque, Vendas, API Gateway, RabbitMQ e JWT)

Este repositório contém um **esqueleto funcional** de uma arquitetura de microserviços para um e-commerce,
com **dois microserviços** (Estoque e Vendas), um **API Gateway** (YARP), **RabbitMQ** para integração assíncrona,
**JWT** para autenticação e **SQL Server** para persistência (via **Entity Framework Core**).

> **Stack**: .NET 8, C#, EF Core, SQL Server, RabbitMQ, YARP (API Gateway), REST, JWT.

## Como rodar (Docker)
Pré-requisitos: **Docker** e **Docker Compose** instalados.

```bash
# 1) Na raiz do projeto
docker compose up -d --build

# 2) Aguardar os containers subirem (RabbitMQ, SQL e os serviços)
# 3) Gateway disponível em: http://localhost:8080
```

### Credenciais de exemplo (JWT)
- Usuário: `admin@example.com`
- Senha: `Admin@123`
- Gere um token fazendo `POST http://localhost:8080/auth/login` com body:
```json
{ "email": "admin@example.com", "password": "Admin@123" }
```
Use o token como `Authorization: Bearer <seu_token>` nas chamadas protegidas.

## Endpoints principais (via Gateway)
- **Auth**: `POST /auth/login`
- **Estoque (Inventory)**:
  - `GET /inventory/products`
  - `GET /inventory/products/{id}`
  - `POST /inventory/products` (protegido)
- **Vendas (Sales)**:
  - `GET /sales/orders`
  - `POST /sales/orders` (protegido) — valida estoque e, ao confirmar, **publica evento** no RabbitMQ
    para o serviço de estoque **baixar o saldo**.

## Fluxo (resumo)
1. Cliente autentica no **/auth/login** e obtém um **JWT**.
2. Cria **pedido** em **/sales/orders** → Sales valida a disponibilidade via HTTP no Inventory.
3. Pedido confirmado → Sales **publica evento** `order.confirmed` no **RabbitMQ**.
4. Inventory está **inscrito** no evento e **atualiza o estoque**.

## Estrutura
```
src/
  ApiGateway/
  InventoryService/
  SalesService/
docker/
  sqlserver/
docker-compose.yml
```

## Dev sem Docker (opcional)
- Requisitos: .NET 8 SDK e SQL Server local (ou altere a connection string).
- Em `src/InventoryService` e `src/SalesService`: `dotnet run`
- Em `src/ApiGateway`: `dotnet run`
- Gateway em `http://localhost:8080`

## Próximos passos (sugestões)
- Criar **migrations** (atualmente usamos `EnsureCreated()` para simplicidade).
- Adicionar **testes unitários** (xUnit) — ver pasta `tests/` (placeholder).
- Observabilidade (Serilog, OpenTelemetry).
- Pagamentos, envio, catálogo enriquecido, etc.
