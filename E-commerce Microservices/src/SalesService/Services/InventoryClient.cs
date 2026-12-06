using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace SalesService.Services;

public class ProductDto
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public decimal Price { get; set; }
    public int Quantity { get; set; }
}

public class InventoryClient(HttpClient http)
{
    public async Task<ProductDto?> GetProductAsync(
        int id,
        string accessToken,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new ArgumentException(
                "An access token is required.",
                nameof(accessToken));
        }

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"/products/{id}");

        request.Headers.Authorization =
            new AuthenticationHeaderValue(
                "Bearer",
                accessToken);

        using var response = await http.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            ct);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();

        var product = await response.Content
            .ReadFromJsonAsync<ProductDto>(
                cancellationToken: ct);

        if (product is null || product.Id != id)
        {
            throw new HttpRequestException(
                "Invalid inventory response.");
        }

        return product;
    }
}
