using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using Yarp.ReverseProxy;

var builder = WebApplication.CreateBuilder(args);

// Swagger do Gateway (documenta as rotas de entrada)
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "API Gateway", Version = "v1" });
});

// Autenticação JWT (o gateway valida o token; serviços também validam)
var key = builder.Configuration["Jwt:Key"] ?? throw new InvalidOperationException("Jwt:Key not configured");
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(opt =>
    {
        opt.RequireHttpsMetadata = false;
        opt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)),
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

// YARP
builder.Services.AddReverseProxy().LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

app.MapGet("/", () => Results.Ok(new { gateway = "ok" }));

// Proteger rotas que apontam para serviços (exceto /auth/*)
app.UseAuthentication();
app.UseAuthorization();

app.MapWhen(ctx => ctx.Request.Path.StartsWithSegments("/auth"), subApp =>
{
    subApp.MapReverseProxy();
});

app.MapWhen(ctx => !ctx.Request.Path.StartsWithSegments("/auth"), subApp =>
{
    subApp.Use(async (ctx, next) =>
    {
        if (!ctx.User.Identity?.IsAuthenticated ?? true)
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        else
            await next();
    });
    subApp.MapReverseProxy();
});

app.Run();
