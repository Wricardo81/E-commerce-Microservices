using System.Text;
using System.Text.Json;
using InventoryService.Data;
using Microsoft.EntityFrameworkCore;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;

namespace InventoryService.Services;

public class OrderConfirmedEvent
{
    public int OrderId { get; set; }
    public List<Item> Items { get; set; } = new();
    public class Item
    {
        public int ProductId { get; set; }
        public int Quantity { get; set; }
    }
}

public class InventoryEventConsumer : BackgroundService
{
    private readonly ILogger<InventoryEventConsumer> _logger;
    private readonly IServiceProvider _provider;
    private readonly string _hostName;

    public InventoryEventConsumer(ILogger<InventoryEventConsumer> logger, IServiceProvider provider, IConfiguration cfg)
    {
        _logger = logger;
        _provider = provider;
        _hostName = cfg["RabbitMq:HostName"] ?? "rabbitmq";
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var factory = new ConnectionFactory { HostName = _hostName };
        var connection = factory.CreateConnection();
        var channel = connection.CreateModel();
        channel.ExchangeDeclare(exchange: "sales", type: ExchangeType.Topic, durable: true);
        var queue = channel.QueueDeclare(queue: "inventory.order.confirmed", durable: true, exclusive: false, autoDelete: false).QueueName;
        channel.QueueBind(queue, "sales", "order.confirmed");

        var consumer = new EventingBasicConsumer(channel);
        consumer.Received += async (_, ea) =>
        {
            try
            {
                var body = ea.Body.ToArray();
                var json = Encoding.UTF8.GetString(body);
                var evt = JsonSerializer.Deserialize<OrderConfirmedEvent>(json);
                if (evt is null) return;

                using var scope = _provider.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<InventoryDbContext>();

                foreach (var item in evt.Items)
                {
                    var product = await db.Products.FirstOrDefaultAsync(p => p.Id == item.ProductId);
                    if (product != null)
                    {
                        product.Quantity -= item.Quantity;
                    }
                }
                await db.SaveChangesAsync();
                _logger.LogInformation("Estoque atualizado a partir do evento do pedido {OrderId}", evt.OrderId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Falha ao processar evento de order.confirmed");
            }
        };

        channel.BasicConsume(queue: queue, autoAck: true, consumer: consumer);
        return Task.CompletedTask;
    }
}
