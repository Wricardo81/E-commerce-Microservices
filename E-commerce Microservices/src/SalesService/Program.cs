using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using RabbitMQ.Client;
using SalesService.Data;
using SalesService.Models;
using SalesService.Services;
using SharedAuth;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<SalesDbContext>(opt =>
    opt.UseSqlServer(builder.Configuration.GetConnectionString("Default")));

builder.Services.AddJwtAuth(builder.Configuration);

// HttpClient para Inventory (usado para validação de disponibilidade)
builder.Services.AddHttpClient<InventoryClient>(http =>
{
    // Em Docker, usamos o nome do serviço; local: http://localhost:8081
    var baseUrl = builder.Configuration["Inventory:BaseUrl"] ?? "http://localhost:8081";
    http.BaseAddress = new Uri(baseUrl);
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "Sales API", Version = "v1" });
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SalesDbContext>();
    db.Database.EnsureCreated();
}

app.UseSwagger();
app.UseSwaggerUI();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => Results.Ok(new { service = "Sales", status = "ok" }));

// Auth de exemplo (em produção, use Identity/IdentityServer)
app.MapPost("/auth/login", (IConfiguration cfg) =>
{
    var key = cfg["Jwt:Key"]!;
    var creds = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256);

    // usuário fixo DEMO
    var claims = new List<Claim>
    {
        new Claim(JwtRegisteredClaimNames.Sub, "admin@example.com"),
        new Claim(ClaimTypes.Name, "Admin")
    };

    var token = new JwtSecurityToken(
        claims: claims,
        expires: DateTime.UtcNow.AddHours(6),
        signingCredentials: creds
    );

    return Results.Ok(new { token = new JwtSecurityTokenHandler().WriteToken(token) });
});

var sales = app.MapGroup("/orders").RequireAuthorization();

sales.MapGet("/", async (SalesDbContext db) =>
    await db.Orders.Include(o => o.Items).AsNoTracking().ToListAsync());

sales.MapPost("/", async (SalesDbContext db, InventoryClient inv, IConfiguration cfg, Order order) =>
{
    // valida disponibilidade consultando Inventory
    foreach (var item in order.Items)
    {
        var product = await inv.GetProductAsync(item.ProductId);
        if (product is null) return Results.BadRequest(new { error = $"Produto {item.ProductId} não encontrado" });
        if (product.Quantity < item.Quantity) return Results.BadRequest(new { error = $"Estoque insuficiente para o produto {item.ProductId}" });
        item.UnitPrice = product.Price;
    }

    order.Status = "Confirmed";
    db.Orders.Add(order);
    await db.SaveChangesAsync();

    // Publica evento no RabbitMQ para Inventory baixar estoque
    var factory = new ConnectionFactory { HostName = cfg["RabbitMq:HostName"] ?? "localhost" };
    using var conn = factory.CreateConnection();
    using var channel = conn.CreateModel();
    channel.ExchangeDeclare("sales", ExchangeType.Topic, durable: true);
    var evt = new
    {
        OrderId = order.Id,
        Items = order.Items.Select(i => new { i.ProductId, i.Quantity }).ToList()
    };
    var body = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(evt));
    channel.BasicPublish(exchange: "sales", routingKey: "order.confirmed", basicProperties: null, body: body);

    return Results.Created($"/orders/{order.Id}", order);
});

app.Run();
