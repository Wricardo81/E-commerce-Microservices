using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using SalesService.Services;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class InventoryClientTests
{
    private sealed class StubHandler(
        Func<HttpRequestMessage, CancellationToken,
            Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return handler(request, cancellationToken);
        }
    }

    private static HttpClient CreateHttp(
        Func<HttpRequestMessage, CancellationToken,
            Task<HttpResponseMessage>> handler)
    {
        return new HttpClient(new StubHandler(handler))
        {
            BaseAddress = new Uri("http://inventory.test/")
        };
    }

    private static HttpResponseMessage Response(
        HttpStatusCode status,
        string body = "")
    {
        return new HttpResponseMessage(status)
        {
            Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json")
        };
    }

    [Fact]
    public async Task InventoryHttp_ValidProduct_ReturnsDto()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(Response(
                HttpStatusCode.OK,
                """{"id":7,"name":"Test","price":12.50,"quantity":4}""")));

        var product = await new InventoryClient(http)
            .GetProductAsync(7, "synthetic-token");

        Assert.NotNull(product);
        Assert.Equal(7, product.Id);
        Assert.Equal(12.50m, product.Price);
        Assert.Equal(4, product.Quantity);
    }

    [Fact]
    public async Task InventoryHttp_Request_UsesCorrectPathAndBearer()
    {
        using var http = CreateHttp((request, ct) =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("/products/9", request.RequestUri!.AbsolutePath);
            Assert.Equal("inventory.test", request.RequestUri.Host);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(
                "synthetic-token",
                request.Headers.Authorization?.Parameter);

            return Task.FromResult(
                Response(HttpStatusCode.NotFound));
        });

        await new InventoryClient(http)
            .GetProductAsync(9, "synthetic-token");

        Assert.Null(http.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public async Task InventoryHttp_NotFound_ReturnsNull()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(Response(HttpStatusCode.NotFound)));

        var product = await new InventoryClient(http)
            .GetProductAsync(1, "synthetic-token");

        Assert.Null(product);
    }

    [Fact]
    public async Task InventoryHttp_Unauthorized_ThrowsHttpException()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(Response(HttpStatusCode.Unauthorized)));

        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, "synthetic-token"));

        Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
    }

    [Fact]
    public async Task InventoryHttp_ServiceFailure_ThrowsHttpException()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(
                Response(HttpStatusCode.ServiceUnavailable)));

        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, "synthetic-token"));

        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            error.StatusCode);
    }

    [Fact]
    public async Task InventoryHttp_Redirect_IsNotSuccessfulResponse()
    {
        using var http = CreateHttp((request, ct) =>
        {
            var response = Response(HttpStatusCode.Redirect);
            response.Headers.Location =
                new Uri("http://other.test/products/1");

            return Task.FromResult(response);
        });

        await Assert.ThrowsAsync<HttpRequestException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, "synthetic-token"));
    }

    [Fact]
    public async Task InventoryHttp_WrongProductId_IsRejected()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(Response(
                HttpStatusCode.OK,
                """{"id":99,"name":"Wrong product"}""")));

        await Assert.ThrowsAsync<HttpRequestException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, "synthetic-token"));
    }

    [Fact]
    public async Task InventoryHttp_MalformedJson_IsRejected()
    {
        using var http = CreateHttp((request, ct) =>
            Task.FromResult(Response(
                HttpStatusCode.OK,
                "{invalid-json")));

        await Assert.ThrowsAsync<JsonException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, "synthetic-token"));
    }

    [Fact]
    public async Task InventoryHttp_EmptyToken_DoesNotSendRequest()
    {
        var calls = 0;

        using var http = CreateHttp((request, ct) =>
        {
            Interlocked.Increment(ref calls);

            return Task.FromResult(
                Response(HttpStatusCode.NotFound));
        });

        await Assert.ThrowsAsync<ArgumentException>(
            () => new InventoryClient(http)
                .GetProductAsync(1, " "));

        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task InventoryHttp_ConcurrentTokens_RemainIsolated()
    {
        using var http = CreateHttp(async (request, ct) =>
        {
            await Task.Yield();

            var id = request.RequestUri!
                .AbsolutePath.Split('/').Last();

            Assert.Equal(
                $"synthetic-{id}",
                request.Headers.Authorization?.Parameter);

            return Response(HttpStatusCode.NotFound);
        });

        var client = new InventoryClient(http);

        var tasks = Enumerable.Range(1, 20)
            .Select(id => client.GetProductAsync(
                id,
                $"synthetic-{id}"));

        var results = await Task.WhenAll(tasks);

        Assert.All(results, product => Assert.Null(product));
        Assert.Null(http.DefaultRequestHeaders.Authorization);
    }
}
