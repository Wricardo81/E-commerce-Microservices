🛒 E-commerce Microservices

📌 Descrição

Este projeto implementa uma arquitetura de microserviços para gerenciamento de estoque e vendas em uma plataforma de e-commerce.
A solução foi construída em .NET Core (C#), com autenticação via JWT, comunicação assíncrona usando RabbitMQ e acesso a dados com Entity Framework e banco relacional.
---
🏗 Arquitetura

O sistema é composto por três serviços principais:

📦 Microserviço de Estoque

# Cadastro de produtos (nome, descrição, preço, quantidade).
# Consulta do catálogo e do estoque disponível.
# Atualização de estoque após uma venda.

🛍 Microserviço de Vendas

# Criação de pedidos (com validação de estoque).
# Consulta de status dos pedidos.
# Notificação ao serviço de estoque após a confirmação de venda.

🚪 API Gateway

# Ponto de entrada centralizado para todas as requisições.
# Roteamento para os microserviços corretos.

📨 RabbitMQ

# Utilizado para comunicação assíncrona entre microserviços (notificação de venda e atualização de estoque).

🔑 Autenticação via JWT

# Garantia de que apenas usuários autenticados possam interagir com o sistema.
---
⚙️ Tecnologias Utilizadas

.NET Core 7+
C#
Entity Framework Core
RabbitMQ
API Gateway (Ocelot ou YARP)
JWT Authentication
SQL Server (ou outro banco relacional)
---
🚀 Como Executar o Projeto

1. Pré-requisitos

.NET SDK
Docker
RabbitMQ
SQL Server

2. Clone o repositório
git clone https://github.com/seu-usuario/ecommerce-microservices.git
cd ecommerce-microservices

3. Subir containers (Banco + RabbitMQ)
docker-compose up -d

4. Executar os microserviços
cd src/EstoqueService
dotnet run

cd src/VendasService
dotnet run

cd src/ApiGateway
dotnet run

5. Testar no Postman

Importe a coleção disponível no repositório:
📂 microservices-ecommerce.postman_collection.json
---
🧪 Testes

Para rodar os testes unitários:

dotnet test

📌 Endpoints Principais

🔑 Autenticação

POST /auth/login → Gera token JWT

📦 Estoque

POST /estoque/produtos → Cadastrar produto
GET /estoque/produtos → Listar produtos
GET /estoque/produtos/{id} → Detalhar produto

🛍 Vendas

POST /vendas/pedidos → Criar pedido
GET /vendas/pedidos → Consultar pedidos
GET /vendas/pedidos/{id} → Status do pedido
---
📊 Futuras Extensões

Microserviço de Pagamentos
Microserviço de Entregas
Monitoramento com Prometheus + Grafana
---
👨‍💻 Autor
Ricardo Santos
Github: Wricardo81
Linkedin: https://www.linkedin.com/in/wildson-ricardo-0244841b8/
---
Projeto desenvolvido como desafio técnico de arquitetura de microserviços em .NET Core.
