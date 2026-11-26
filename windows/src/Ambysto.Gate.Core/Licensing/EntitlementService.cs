using System;
using System.Collections.Generic;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.Licensing;

/// <summary>
/// SPEC §13 &amp; §15: Manages Free / Pro entitlement state and syncs it with <see cref="RuleStore"/>.
/// Also exposes the Steady link contract behind an interface (hidden until the Kit contract lands).
/// </summary>
public interface ISteadyQualityLink
{
    bool IsContractPublished { get; }
    bool IsDegradedQualityReported { get; }
}

public sealed class UnpublishedSteadyQualityLink : ISteadyQualityLink
{
    public static UnpublishedSteadyQualityLink Instance { get; } = new();
    public bool IsContractPublished => false;
    public bool IsDegradedQualityReported => false;
}

public sealed class EntitlementService
{
    private readonly ILicenseCheck _verifier;
    private readonly RuleStore _store;

    public GateEdition CurrentEdition => _store.Edition;
    public LicenseFacts? ActiveLicense { get; private set; }
    public string? LastRefusalReason { get; private set; }
    public ISteadyQualityLink SteadyLink { get; }

    public bool IsSteadyLinkVisible =>
        CurrentEdition == GateEdition.Pro && SteadyLink.IsContractPublished;

    public bool ShowPurchaseReminder => false; // SPEC §13 line 203: No purchase reminder while suite has no purchase page

    public EntitlementService(
        RuleStore store,
        ILicenseCheck? verifier = null,
        ISteadyQualityLink? steadyLink = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _verifier = verifier ?? GateLicenseConfig.Instance;
        SteadyLink = steadyLink ?? UnpublishedSteadyQualityLink.Instance;
    }

    public bool TryActivateKey(string keyText)
    {
        if (string.IsNullOrWhiteSpace(keyText))
        {
            LastRefusalReason = "Enter a license key.";
            return false;
        }

        LicenseCheckResult check = _verifier.Verify(keyText.Trim());
        if (check.License is { } facts)
        {
            ActiveLicense = facts;
            LastRefusalReason = null;
            _store.Edition = GateEdition.Pro;
            return true;
        }

        LastRefusalReason = check.RefusalReason ?? "Invalid license key.";
        return false;
    }

    public void DeactivateToFree()
    {
        ActiveLicense = null;
        LastRefusalReason = null;
        // SPEC §13 line 204 & §15 line 260:
        // Timed rules, lists, history beyond 24 h, and journal entries beyond the last change
        // remain stored in RuleStore / ActivityStore / Journal and become inactive/hidden in Free.
        _store.Edition = GateEdition.Free;
    }

#if DEBUG
    public void EnableProForDebugQa()
    {
        ActiveLicense = new LicenseFacts("Debug QA", new HashSet<string> { GateLicenseConfig.ProductId });
        LastRefusalReason = null;
        _store.Edition = GateEdition.Pro;
    }
#endif
}
