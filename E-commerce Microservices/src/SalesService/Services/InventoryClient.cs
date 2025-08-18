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
    public async Task<ProductDto?> GetProductAsync(int id, CancellationToken ct = default)
    {
        var resp = await http.GetAsync($"/products/{id}", ct);
        if (!resp.IsSuccessStatusCode) return null;
        return await resp.Content.ReadFromJsonAsync<ProductDto>(cancellationToken: ct);
    }
}
