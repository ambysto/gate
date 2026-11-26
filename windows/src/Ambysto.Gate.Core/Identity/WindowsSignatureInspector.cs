using System;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace Ambysto.Gate.Core.Identity;

public interface ISignatureInspector
{
    ProgramSignature InspectFile(string filePath);
}

public sealed class WindowsSignatureInspector : ISignatureInspector
{
    public static WindowsSignatureInspector Instance { get; } = new();

    ProgramSignature ISignatureInspector.InspectFile(string filePath) => InspectFile(filePath);

    public static ProgramSignature InspectFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return ProgramSignature.UnsignedBinary();
        }

        try
        {
            using X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath);
            using X509Certificate2 cert2 = new(cert);
            string subject = cert2.Subject ?? string.Empty;
            string issuer = cert2.Issuer ?? string.Empty;
            string thumbprint = cert2.Thumbprint ?? "UNKNOWN";
            string fileName = Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();

            bool isWindowsPlatform =
                subject.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase) &&
                issuer.Contains("Microsoft Windows Production PCA", StringComparison.OrdinalIgnoreCase);

            if (isWindowsPlatform)
            {
                return ProgramSignature.Platform($"com.microsoft.windows.{fileName}");
            }

            bool isStore =
                filePath.Contains("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) ||
                filePath.Contains("/WindowsApps/", StringComparison.OrdinalIgnoreCase);

            if (isStore)
            {
                return ProgramSignature.Store($"msstore.{fileName}");
            }

            string org = ExtractCnOrOrg(subject);
            return ProgramSignature.DeveloperId(
                signingId: $"win.{org.ToLowerInvariant().Replace(' ', '.')}.{fileName}",
                teamId: thumbprint.Length >= 12 ? thumbprint[..12] : thumbprint,
                teamName: org);
        }
        catch (Exception)
        {
            return ProgramSignature.UnsignedBinary();
        }
    }

    private static string ExtractCnOrOrg(string distinguishedName)
    {
        foreach (string part in distinguishedName.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("O=", StringComparison.OrdinalIgnoreCase) && part.Length > 2)
            {
                return part[2..].Trim('"');
            }

            if (part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) && part.Length > 3)
            {
                return part[3..].Trim('"');
            }
        }

        return "Publisher";
    }
}
