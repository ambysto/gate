using System;
using System.Collections.Generic;
using Ambysto.Kit.Licensing;

namespace Ambysto.Gate.Core.Licensing;

public sealed record LicenseFacts(
    string Licensee,
    IReadOnlySet<string> ProductIds);

public sealed record LicenseCheckResult(
    LicenseFacts? License,
    string? RefusalReason);

public interface ILicenseCheck
{
    LicenseCheckResult Verify(string keyText);
}

public sealed class GateLicenseConfig : ILicenseCheck
{
    public const string ProductId = "gate";
    public const string LegacyProductId = "guard";

    private static readonly LicenseVerifier Verifier = new();

    public static GateLicenseConfig Instance { get; } = new();

    public static string KitProductId => ProductInfo.Id(Product.Gate);

    public LicenseCheckResult Verify(string keyText)
    {
        ArgumentNullException.ThrowIfNull(keyText);
        var result = Verifier.Verify(keyText);
        if (result.License is { } license)
        {
            var products = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Product product in license.Products)
            {
                products.Add(ProductInfo.Id(product));
            }

            if (!products.Contains(ProductId) && !products.Contains(LegacyProductId))
            {
                return new LicenseCheckResult(
                    null,
                    "This license key does not include Ambysto Gate.");
            }

            return new LicenseCheckResult(new LicenseFacts(license.Licensee, products), null);
        }

        string reasonText = result.Reason is { } reason
            ? LicenseReasonInfo.Message(reason)
            : "License key could not be verified.";
        return new LicenseCheckResult(null, reasonText);
    }
}
