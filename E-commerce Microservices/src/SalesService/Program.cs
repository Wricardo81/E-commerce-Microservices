using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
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
    http.Timeout = TimeSpan.FromSeconds(10);
})
.ConfigurePrimaryHttpMessageHandler(() =>
    new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false
    });

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "Sales API", Version = "v1" });
});

// Register the shared credential validation services.
SalesService.Auth.AuthServiceCollectionExtensions
    .AddCredentialValidation(builder.Services);

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SalesDbContext>();
    db.Database.EnsureCreated();
}

app.UseSwagger();
app.UseSwaggerUI();

// Apply login transport protections before authentication.
app.UseMiddleware<SalesService.Auth.AuthenticationProtectionMiddleware>();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => Results.Ok(new { service = "Sales", status = "ok" }));

// Login is disabled by default until explicitly enabled.
app.MapPost(
    "/auth/login",
    (RequestDelegate)SalesService.Auth.AuthenticationLoginEndpoint.HandleAsync
).AllowAnonymous();

var sales = app.MapGroup("/orders").RequireAuthorization();

sales.MapGet("/", async (SalesDbContext db) =>
    await db.Orders.Include(o => o.Items).AsNoTracking().ToListAsync());

sales.MapPost("/", async (SalesDbContext db, InventoryClient inv, IConfiguration cfg, Order order, HttpContext context) =>
{
    // Forward only the bearer token of the authenticated request.
    if (context.User.Identity?.IsAuthenticated != true ||
        context.Request.Headers.Authorization.Count != 1 ||
        !AuthenticationHeaderValue.TryParse(
            context.Request.Headers.Authorization.ToString(),
            out var authorization) ||
        authorization is null ||
        !string.Equals(
            authorization.Scheme,
            "Bearer",
            StringComparison.OrdinalIgnoreCase) ||
        string.IsNullOrWhiteSpace(authorization.Parameter))
    {
        return Results.Unauthorized();
    }

    var accessToken = authorization.Parameter;

    // Validate availability against Inventory.
    foreach (var item in order.Items)
    {
        ProductDto? product;

        try
        {
            using var timeout =
                CancellationTokenSource.CreateLinkedTokenSource(
                    context.RequestAborted);

            timeout.CancelAfter(TimeSpan.FromSeconds(10));

            product = await inv.GetProductAsync(
                item.ProductId,
                accessToken,
                timeout.Token);
        }
        catch (HttpRequestException)
        {
            return Results.Problem(
                title: "Inventory service unavailable",
                statusCode: StatusCodes.Status502BadGateway);
        }
        catch (JsonException)
        {
            return Results.Problem(
                title: "Invalid inventory response",
                statusCode: StatusCodes.Status502BadGateway);
        }
        catch (NotSupportedException)
        {
            return Results.Problem(
                title: "Invalid inventory response",
                statusCode: StatusCodes.Status502BadGateway);
        }
        catch (OperationCanceledException)
            when (!context.RequestAborted.IsCancellationRequested)
        {
            return Results.Problem(
                title: "Inventory service timeout",
                statusCode: StatusCodes.Status504GatewayTimeout);
        }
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
