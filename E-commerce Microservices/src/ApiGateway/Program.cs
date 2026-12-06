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
var config = builder.Configuration;
var services = builder.Services;

var encodedKey = config["Jwt:Key"];
var issuer = config["Jwt:Issuer"];
var audience = config["Jwt:Audience"];

if (string.IsNullOrWhiteSpace(encodedKey) ||
    encodedKey.Length > 4096 ||
    string.IsNullOrWhiteSpace(issuer) ||
    string.IsNullOrWhiteSpace(audience) ||
    issuer.Length > 256 ||
    audience.Length > 256 ||
    issuer != issuer.Trim() ||
    audience != audience.Trim())
{
    throw new InvalidOperationException(
        "JWT configuration is missing or invalid.");
}

byte[] keyBytes;

try
{
    keyBytes = Convert.FromBase64String(encodedKey);
}
catch (FormatException)
{
    throw new InvalidOperationException(
        "JWT signing key must use valid Base64.");
}

if (keyBytes.Length < 32 ||
    Convert.ToBase64String(keyBytes) != encodedKey)
{
    throw new InvalidOperationException(
        "JWT signing key must contain at least 32 bytes in canonical Base64.");
}

var signingKey = new SymmetricSecurityKey(keyBytes);

services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.RequireHttpsMetadata = true;
        options.SaveToken = false;
        options.IncludeErrorDetails = false;
        options.MapInboundClaims = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub"
        };
    });

services.AddAuthorization();

// YARP
builder.Services.AddReverseProxy().LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

app.MapGet("/", () => Results.Ok(new { gateway = "ok" }));

// Proteger rotas que apontam para serviços (exceto /auth/*)
app.UseAuthentication();
app.UseAuthorization();

// Route authorization is configured in YARP.
app.MapReverseProxy();

app.Run();
