using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ambysto.Gate.Core.AppModel;

namespace Ambysto.Gate.Core.Licensing;

internal sealed record SuiteGlanceDto(
    [property: JsonPropertyName("product")] string Product,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("summary")] string Summary,
    [property: JsonPropertyName("updatedAtUtc")] DateTimeOffset UpdatedAtUtc);

/// <summary>
/// Writes a lightweight suite status snapshot for Ambysto Gate.
/// </summary>
public static class SuiteGlanceWriter
{
    public static void WriteGlance(
        string dataDirectory,
        MenuStatusModel status,
        DateTimeOffset nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        ArgumentNullException.ThrowIfNull(status);

        try
        {
            Directory.CreateDirectory(dataDirectory);
            string path = Path.Combine(dataDirectory, "glance.json");
            var dto = new SuiteGlanceDto(
                Product: GateLicenseConfig.ProductId,
                State: status.IconState.ToString().ToLowerInvariant(),
                Summary: status.StatusLine,
                UpdatedAtUtc: nowUtc);

            string json = JsonSerializer.Serialize(dto);
            File.WriteAllText(path, json, Encoding.UTF8);
        }
        catch
        {
            // Non-critical status snapshot
        }
    }
}
