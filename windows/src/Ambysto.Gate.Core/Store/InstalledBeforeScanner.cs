using System;
using System.Collections.Generic;
using System.IO;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Trust;

namespace Ambysto.Gate.Core.Store;

public sealed record ScannedExecutableItem(
    string Path,
    DateTimeOffset InstalledAtUtc,
    bool IsOnInternalFixedDisk,
    ProgramSignature Signature,
    IReadOnlyList<ScannedExecutableItem>? NestedHelpers = null);

/// <summary>
/// SPEC §8 &amp; §15: Records identities of validly signed applications installed on internal disks
/// before Gate setup completes, including nested helpers signed by the same team (or Platform).
/// </summary>
public static class InstalledBeforeScanner
{
    public static IReadOnlySet<ProgramIdentity> ScanItems(
        IEnumerable<ScannedExecutableItem> topLevelBundles,
        DateTimeOffset setupCompletedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(topLevelBundles);

        var recorded = new HashSet<ProgramIdentity>();

        foreach (ScannedExecutableItem bundle in topLevelBundles)
        {
            if (!bundle.IsOnInternalFixedDisk)
            {
                continue;
            }

            if (bundle.InstalledAtUtc > setupCompletedAtUtc)
            {
                continue;
            }

            if (!IsEligibleBundleSignature(bundle.Signature) ||
                ExclusionList.IsExcluded(bundle.Path))
            {
                continue;
            }

            ProgramIdentity bundleIdentity = ProgramIdentity.From(bundle.Signature, bundle.Path);
            if (!bundleIdentity.IsSignedIdentity)
            {
                continue;
            }

            recorded.Add(bundleIdentity);

            if (bundle.NestedHelpers is not null)
            {
                foreach (ScannedExecutableItem helper in bundle.NestedHelpers)
                {
                    if (!helper.IsOnInternalFixedDisk ||
                        ExclusionList.IsExcluded(helper.Path) ||
                        !IsEligibleBundleSignature(helper.Signature))
                    {
                        continue;
                    }

                    if (!HasMatchingSignerTeam(bundle.Signature, helper.Signature))
                    {
                        continue;
                    }

                    ProgramIdentity helperIdentity = ProgramIdentity.From(helper.Signature, helper.Path);
                    if (helperIdentity.IsSignedIdentity)
                    {
                        recorded.Add(helperIdentity);
                    }
                }
            }
        }

        return recorded;
    }

    public static IReadOnlySet<ProgramIdentity> ScanLocalApplicationRoots(DateTimeOffset setupCompletedAtUtc)
    {
        var roots = new List<string>();
        string localPrograms = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs");
        if (Directory.Exists(localPrograms))
        {
            roots.Add(localPrograms);
        }

        var items = new List<ScannedExecutableItem>();
        foreach (string root in roots)
        {
            try
            {
                string? driveRoot = Path.GetPathRoot(root);
                bool isFixed = !string.IsNullOrEmpty(driveRoot) &&
                               new DriveInfo(driveRoot).DriveType == DriveType.Fixed;
                if (!isFixed)
                {
                    continue;
                }

                foreach (string appDir in Directory.EnumerateDirectories(root))
                {
                    string[] exes = Directory.GetFiles(appDir, "*.exe", SearchOption.TopDirectoryOnly);
                    if (exes.Length == 0)
                    {
                        continue;
                    }

                    string primaryExe = exes[0];
                    DateTimeOffset createdUtc = new(File.GetCreationTimeUtc(primaryExe), TimeSpan.Zero);
                    ProgramSignature sig = WindowsSignatureInspector.InspectFile(primaryExe);
                    items.Add(new ScannedExecutableItem(primaryExe, createdUtc, true, sig));
                }
            }
            catch
            {
                // Ignore inaccessible directories during best-effort scan
            }
        }

        return ScanItems(items, setupCompletedAtUtc);
    }

    private static bool IsEligibleBundleSignature(ProgramSignature signature)
    {
        if (!signature.IsValid)
        {
            return false;
        }

        return signature.Kind is SignatureKind.SystemPlatform or SignatureKind.AppStore or SignatureKind.TeamSigned;
    }

    private static bool HasMatchingSignerTeam(ProgramSignature parent, ProgramSignature nested)
    {
        if (parent.Kind == SignatureKind.SystemPlatform)
        {
            return nested.Kind == SignatureKind.SystemPlatform;
        }

        if (!string.IsNullOrWhiteSpace(parent.TeamId))
        {
            return string.Equals(parent.TeamId, nested.TeamId, StringComparison.Ordinal);
        }

        return parent.Kind == nested.Kind &&
               string.Equals(parent.SigningId, nested.SigningId, StringComparison.Ordinal);
    }
}
