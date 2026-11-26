using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Ambysto.Gate.Core.Destination;
using Ambysto.Gate.Core.Store;

namespace Ambysto.Gate.Core.Network;

public enum OutsideServiceKind
{
    PublicAddress,
    PublicList,
}

public sealed record OutsideServiceDescriptor(
    string Id,
    string Name,
    OutsideServiceKind Kind,
    string TermsUrl,
    bool DisallowsPublicDnsResolvers = false);

public sealed record ResponsibilityNoteModel(
    IReadOnlyList<string> Paragraphs,
    IReadOnlyList<OutsideServiceDescriptor> NamedServices,
    string ConfirmButtonLabel,
    string CancelButtonLabel,
    bool HasDefaultButton);

public enum ListCheckServiceStatus
{
    AnsweredNotListed,
    AnsweredListed,
    DidNotAnswer,
    NotUsedWithCurrentDnsServers,
}

public sealed record ListServiceCheckOutcome(
    string ServiceId,
    string ServiceName,
    ListCheckServiceStatus Status,
    string StatusText,
    string? ListedReasonText = null);

public sealed record PublicListCheckResult(
    string TargetChecked,
    DateTimeOffset CheckedAtUtc,
    int ListedCount,
    int CheckedCount,
    string SummaryText,
    IReadOnlyList<ListServiceCheckOutcome> Outcomes,
    bool ReturnedFromCache = false,
    string ActionButtonLabel = "Check public lists",
    string? ErrorBanner = null);

public sealed record PublicAddressLookupResult(
    IpAddressValue? PublicIPv4,
    IpAddressValue? PublicIPv6,
    string ServiceName,
    DateTimeOffset CheckedAtUtc,
    bool DidNotAnswer = false,
    bool ReturnedFromCache = false,
    string ActionButtonLabel = "Look up",
    string? ErrorBanner = null);

public sealed record DestinationCheckBundleResult(
    PublicListCheckResult IpResult,
    PublicListCheckResult? ProvidedNameResult,
    bool RequiresResponsibilityNote = false,
    string? DisabledReason = null,
    string? ErrorBanner = null);

public interface IOutsideLookupTransport
{
    bool IsInternetConnected();

    Task<(IpAddressValue? IPv4, IpAddressValue? IPv6)> QueryPublicAddressAsync(
        OutsideServiceDescriptor service,
        CancellationToken cancellationToken);

    Task<(bool Listed, string? ReasonText)> QueryPublicListAsync(
        OutsideServiceDescriptor service,
        string targetAddressOrName,
        CancellationToken cancellationToken);
}

public sealed class OfflineOutsideLookupTransport : IOutsideLookupTransport
{
    public bool InternetConnected { get; set; } = true;

    public Task<(IpAddressValue? IPv4, IpAddressValue? IPv6)> QueryPublicAddressAsync(
        OutsideServiceDescriptor service,
        CancellationToken cancellationToken) =>
        Task.FromResult<(IpAddressValue?, IpAddressValue?)>((null, null));

    public Task<(bool Listed, string? ReasonText)> QueryPublicListAsync(
        OutsideServiceDescriptor service,
        string targetAddressOrName,
        CancellationToken cancellationToken) =>
        Task.FromResult<(bool, string?)>((false, null));

    public bool IsInternetConnected() => InternetConnected;
}

/// <summary>
/// SPEC §17: User-initiated outside look-ups (public IPv4/IPv6 address and public list checks).
/// Off by default; requires reading the responsibility note first; 10 s timeout per service;
/// 1 h in-memory cache; never written to disk; never used for decisions.
/// </summary>
public sealed class OutsideLookupService
{
    public static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(1);

    public const string LocalAddressNothingToCheckMessage = "Local address: nothing to check";
    public const string NoInternetConnectionMessage = "Not connected to the internet; nothing was looked up.";
    public const string DidNotAnswerLabel = "did not answer";
    public const string NotUsedWithCurrentDnsLabel = "not used with your current DNS servers";

    private static readonly FrozenSet<string> LargePublicDnsResolvers = new[]
    {
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<OutsideServiceDescriptor> BuiltInServices { get; } =
    [
        new OutsideServiceDescriptor(
            Id: "ipify",
            Name: "ipify.org",
            Kind: OutsideServiceKind.PublicAddress,
            TermsUrl: "https://www.ipify.org",
            DisallowsPublicDnsResolvers: false),
        new OutsideServiceDescriptor(
            Id: "spamhaus-zen",
            Name: "Spamhaus ZEN",
            Kind: OutsideServiceKind.PublicList,
            TermsUrl: "https://www.spamhaus.org/organization/dnsblusage/",
            DisallowsPublicDnsResolvers: true),
        new OutsideServiceDescriptor(
            Id: "blocklist-de",
            Name: "Blocklist.de",
            Kind: OutsideServiceKind.PublicList,
            TermsUrl: "https://www.blocklist.de/en/index.html",
            DisallowsPublicDnsResolvers: false),
        new OutsideServiceDescriptor(
            Id: "sorbs-dnsbl",
            Name: "SORBS DNSBL",
            Kind: OutsideServiceKind.PublicList,
            TermsUrl: "http://www.sorbs.net/general/using.shtml",
            DisallowsPublicDnsResolvers: false),
    ];

    private readonly RuleStore _store;
    private readonly IOutsideLookupTransport _transport;
    private readonly Dictionary<string, PublicListCheckResult> _listCache = new(StringComparer.OrdinalIgnoreCase);
    private PublicAddressLookupResult? _cachedPublicAddress;
    private Func<Task>? _pendingActionAfterTurnOn;

    public bool IsResponsibilityNoteOpen { get; private set; }

    public OutsideLookupService(RuleStore store, IOutsideLookupTransport? transport = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _transport = transport ?? new OfflineOutsideLookupTransport();
    }

    public static ResponsibilityNoteModel BuildResponsibilityNote()
    {
        string publicIpServices = string.Join(", ", BuiltInServices
            .Where(s => s.Kind == OutsideServiceKind.PublicAddress)
            .Select(s => s.Name));
        string listServices = string.Join(", ", BuiltInServices
            .Where(s => s.Kind == OutsideServiceKind.PublicList)
            .Select(s => s.Name));

        var paragraphs = new List<string>
        {
            $"1. What is sent and to whom: looking up your public address sends a request to {publicIpServices}, which sees this computer's public address. Checking public lists sends the address or name being checked to each named list service ({listServices}) through the DNS servers this computer currently uses, which can also see it.",
            "2. Gate sends nothing else: no app names, no Activity history, and no personal identifiers.",
            "3. Results come from those outside services, may be wrong or out of date, and represent what each list reports, not a finding by Gate.",
            "4. You decide what to do with a result, and you are responsible for your use of the look-ups and for following each service's terms.",
            "5. Outside look-ups can be turned off at any time in Settings.",
        };

        return new ResponsibilityNoteModel(
            Paragraphs: paragraphs,
            NamedServices: BuiltInServices,
            ConfirmButtonLabel: "Turn on look-ups",
            CancelButtonLabel: "Not now",
            HasDefaultButton: false);
    }

    public void RequestTurnOnInSettings()
    {
        if (!_store.Settings.OutsideLookupsEnabled)
        {
            IsResponsibilityNoteOpen = true;
            _pendingActionAfterTurnOn = null;
        }
    }

    public async Task ConfirmTurnOnLookupsAsync(DateTimeOffset nowUtc)
    {
        IsResponsibilityNoteOpen = false;
        if (!_store.Settings.OutsideLookupsEnabled)
        {
            _store.UpdateSettings(_store.Settings with { OutsideLookupsEnabled = true }, nowUtc);
        }

        if (_pendingActionAfterTurnOn is { } pending)
        {
            _pendingActionAfterTurnOn = null;
            await pending().ConfigureAwait(false);
        }
    }

    public void CancelResponsibilityNote()
    {
        IsResponsibilityNoteOpen = false;
        _pendingActionAfterTurnOn = null;
    }

    public void TurnOffLookups(DateTimeOffset nowUtc)
    {
        IsResponsibilityNoteOpen = false;
        _pendingActionAfterTurnOn = null;
        if (_store.Settings.OutsideLookupsEnabled)
        {
            _store.UpdateSettings(_store.Settings with { OutsideLookupsEnabled = false }, nowUtc);
        }
    }

    public static bool CanCheckAddress(IpAddressValue ip, out string? disabledReason)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (ip.IsPrivateOrLocal)
        {
            disabledReason = LocalAddressNothingToCheckMessage;
            return false;
        }

        disabledReason = null;
        return true;
    }

    public static bool CanCheckName(string? name, out string? disabledReason)
    {
        if (string.IsNullOrWhiteSpace(name) || !HostNameValue.TryParse(name, out HostNameValue host))
        {
            disabledReason = LocalAddressNothingToCheckMessage;
            return false;
        }

        if (host.Normalized.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(host.Normalized, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            disabledReason = LocalAddressNothingToCheckMessage;
            return false;
        }

        disabledReason = null;
        return true;
    }

    public async Task<PublicAddressLookupResult?> PressLookupPublicAddressAsync(
        DateTimeOffset nowUtc,
        bool checkAgain = false)
    {
        if (!_store.Settings.OutsideLookupsEnabled)
        {
            IsResponsibilityNoteOpen = true;
            _pendingActionAfterTurnOn = () => PressLookupPublicAddressAsync(nowUtc, checkAgain);
            return null;
        }

        if (!checkAgain &&
            _cachedPublicAddress is { } cached &&
            !cached.DidNotAnswer &&
            cached.ErrorBanner is null &&
            nowUtc - cached.CheckedAtUtc < CacheLifetime)
        {
            return cached with
            {
                ReturnedFromCache = true,
                ActionButtonLabel = "Check again",
            };
        }

        OutsideServiceDescriptor service = BuiltInServices.First(s => s.Kind == OutsideServiceKind.PublicAddress);

        if (!_transport.IsInternetConnected())
        {
            return new PublicAddressLookupResult(
                PublicIPv4: null,
                PublicIPv6: null,
                ServiceName: service.Name,
                CheckedAtUtc: nowUtc,
                ErrorBanner: NoInternetConnectionMessage);
        }

        using var cts = new CancellationTokenSource(ServiceTimeout);
        try
        {
            Task<(IpAddressValue? IPv4, IpAddressValue? IPv6)> queryTask =
                _transport.QueryPublicAddressAsync(service, cts.Token);
            Task completed = await Task.WhenAny(queryTask, Task.Delay(ServiceTimeout, cts.Token)).ConfigureAwait(false);
            if (completed != queryTask)
            {
                return new PublicAddressLookupResult(
                    PublicIPv4: null,
                    PublicIPv6: null,
                    ServiceName: service.Name,
                    CheckedAtUtc: nowUtc,
                    DidNotAnswer: true);
            }

            (IpAddressValue? v4, IpAddressValue? v6) = await queryTask.ConfigureAwait(false);
            var fresh = new PublicAddressLookupResult(
                PublicIPv4: v4,
                PublicIPv6: v6,
                ServiceName: service.Name,
                CheckedAtUtc: nowUtc,
                DidNotAnswer: v4 is null && v6 is null,
                ReturnedFromCache: false,
                ActionButtonLabel: "Check again");
            _cachedPublicAddress = fresh;
            return fresh;
        }
        catch (OperationCanceledException)
        {
            return new PublicAddressLookupResult(
                PublicIPv4: null,
                PublicIPv6: null,
                ServiceName: service.Name,
                CheckedAtUtc: nowUtc,
                DidNotAnswer: true);
        }
    }

    public async Task<PublicListCheckResult?> PressCheckPublicListsForAddressAsync(
        IpAddressValue address,
        IReadOnlyList<IpAddressValue> currentDnsServers,
        DateTimeOffset nowUtc,
        bool checkAgain = false)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(currentDnsServers);

        if (!CanCheckAddress(address, out string? disabledReason))
        {
            return new PublicListCheckResult(
                TargetChecked: address.CanonicalString,
                CheckedAtUtc: nowUtc,
                ListedCount: 0,
                CheckedCount: 0,
                SummaryText: disabledReason!,
                Outcomes: Array.Empty<ListServiceCheckOutcome>(),
                ErrorBanner: disabledReason);
        }

        if (!_store.Settings.OutsideLookupsEnabled)
        {
            IsResponsibilityNoteOpen = true;
            _pendingActionAfterTurnOn = () => PressCheckPublicListsForAddressAsync(address, currentDnsServers, nowUtc, checkAgain);
            return null;
        }

        return await CheckSingleTargetAgainstListsAsync(
            address.CanonicalString,
            currentDnsServers,
            nowUtc,
            checkAgain).ConfigureAwait(false);
    }

    /// <summary>
    /// SPEC §17: Kind (c) checks the destination IP address, and also the name ONLY when it was provided
    /// with the connection; names from the display cache or reverse DNS are labels only and are NEVER checked.
    /// </summary>
    public async Task<DestinationCheckBundleResult> PressCheckDestinationAsync(
        IpAddressValue destinationIp,
        string? providedNameWithConnection,
        string? displayCacheOrReverseNameIgnored,
        IReadOnlyList<IpAddressValue> currentDnsServers,
        DateTimeOffset nowUtc,
        bool checkAgain = false)
    {
        ArgumentNullException.ThrowIfNull(destinationIp);
        ArgumentNullException.ThrowIfNull(currentDnsServers);

        // Explicitly ignore displayCacheOrReverseNameIgnored per SPEC §17
        _ = displayCacheOrReverseNameIgnored;

        if (!CanCheckAddress(destinationIp, out string? ipDisabledReason))
        {
            return new DestinationCheckBundleResult(
                IpResult: new PublicListCheckResult(
                    destinationIp.CanonicalString,
                    nowUtc,
                    0,
                    0,
                    ipDisabledReason!,
                    Array.Empty<ListServiceCheckOutcome>(),
                    ErrorBanner: ipDisabledReason),
                ProvidedNameResult: null,
                DisabledReason: ipDisabledReason);
        }

        if (!_store.Settings.OutsideLookupsEnabled)
        {
            IsResponsibilityNoteOpen = true;
            _pendingActionAfterTurnOn = () => PressCheckDestinationAsync(
                destinationIp,
                providedNameWithConnection,
                null,
                currentDnsServers,
                nowUtc,
                checkAgain);
            return new DestinationCheckBundleResult(
                IpResult: new PublicListCheckResult(
                    destinationIp.CanonicalString,
                    nowUtc,
                    0,
                    0,
                    string.Empty,
                    Array.Empty<ListServiceCheckOutcome>()),
                ProvidedNameResult: null,
                RequiresResponsibilityNote: true);
        }

        if (!_transport.IsInternetConnected())
        {
            var offlineRes = new PublicListCheckResult(
                destinationIp.CanonicalString,
                nowUtc,
                0,
                0,
                NoInternetConnectionMessage,
                Array.Empty<ListServiceCheckOutcome>(),
                ErrorBanner: NoInternetConnectionMessage);
            return new DestinationCheckBundleResult(
                IpResult: offlineRes,
                ProvidedNameResult: null,
                ErrorBanner: NoInternetConnectionMessage);
        }

        PublicListCheckResult ipRes = await CheckSingleTargetAgainstListsAsync(
            destinationIp.CanonicalString,
            currentDnsServers,
            nowUtc,
            checkAgain).ConfigureAwait(false);

        PublicListCheckResult? nameRes = null;
        if (!string.IsNullOrWhiteSpace(providedNameWithConnection) &&
            CanCheckName(providedNameWithConnection, out _) &&
            HostNameValue.TryParse(providedNameWithConnection, out HostNameValue normalizedName))
        {
            nameRes = await CheckSingleTargetAgainstListsAsync(
                normalizedName.Normalized,
                currentDnsServers,
                nowUtc,
                checkAgain).ConfigureAwait(false);
        }

        return new DestinationCheckBundleResult(
            IpResult: ipRes,
            ProvidedNameResult: nameRes);
    }

    private async Task<PublicListCheckResult> CheckSingleTargetAgainstListsAsync(
        string target,
        IReadOnlyList<IpAddressValue> currentDnsServers,
        DateTimeOffset nowUtc,
        bool checkAgain)
    {
        if (!checkAgain &&
            _listCache.TryGetValue(target, out PublicListCheckResult? cached) &&
            cached.ErrorBanner is null &&
            nowUtc - cached.CheckedAtUtc < CacheLifetime)
        {
            return cached with
            {
                ReturnedFromCache = true,
                ActionButtonLabel = "Check again",
            };
        }

        if (!_transport.IsInternetConnected())
        {
            return new PublicListCheckResult(
                TargetChecked: target,
                CheckedAtUtc: nowUtc,
                ListedCount: 0,
                CheckedCount: 0,
                SummaryText: NoInternetConnectionMessage,
                Outcomes: Array.Empty<ListServiceCheckOutcome>(),
                ErrorBanner: NoInternetConnectionMessage);
        }

        bool usesPublicDns = currentDnsServers.Any(d => LargePublicDnsResolvers.Contains(d.CanonicalString));
        List<OutsideServiceDescriptor> listServices = BuiltInServices
            .Where(s => s.Kind == OutsideServiceKind.PublicList)
            .ToList();

        var outcomes = new List<ListServiceCheckOutcome>(listServices.Count);
        int listedCount = 0;
        int checkedCount = 0;

        foreach (OutsideServiceDescriptor svc in listServices)
        {
            if (svc.DisallowsPublicDnsResolvers && usesPublicDns)
            {
                outcomes.Add(new ListServiceCheckOutcome(
                    ServiceId: svc.Id,
                    ServiceName: svc.Name,
                    Status: ListCheckServiceStatus.NotUsedWithCurrentDnsServers,
                    StatusText: NotUsedWithCurrentDnsLabel));
                continue;
            }

            using var cts = new CancellationTokenSource(ServiceTimeout);
            try
            {
                Task<(bool Listed, string? ReasonText)> queryTask =
                    _transport.QueryPublicListAsync(svc, target, cts.Token);
                Task completed = await Task.WhenAny(queryTask, Task.Delay(ServiceTimeout, cts.Token)).ConfigureAwait(false);
                if (completed != queryTask)
                {
                    outcomes.Add(new ListServiceCheckOutcome(
                        ServiceId: svc.Id,
                        ServiceName: svc.Name,
                        Status: ListCheckServiceStatus.DidNotAnswer,
                        StatusText: DidNotAnswerLabel));
                    continue;
                }

                (bool listed, string? reason) = await queryTask.ConfigureAwait(false);
                checkedCount++;
                if (listed)
                {
                    listedCount++;
                    outcomes.Add(new ListServiceCheckOutcome(
                        ServiceId: svc.Id,
                        ServiceName: svc.Name,
                        Status: ListCheckServiceStatus.AnsweredListed,
                        StatusText: reason ?? "Listed",
                        ListedReasonText: reason ?? "Listed"));
                }
                else
                {
                    outcomes.Add(new ListServiceCheckOutcome(
                        ServiceId: svc.Id,
                        ServiceName: svc.Name,
                        Status: ListCheckServiceStatus.AnsweredNotListed,
                        StatusText: "Not listed"));
                }
            }
            catch (OperationCanceledException)
            {
                outcomes.Add(new ListServiceCheckOutcome(
                    ServiceId: svc.Id,
                    ServiceName: svc.Name,
                    Status: ListCheckServiceStatus.DidNotAnswer,
                    StatusText: DidNotAnswerLabel));
            }
        }

        string summary = $"On {listedCount} of {checkedCount} lists checked";
        var result = new PublicListCheckResult(
            TargetChecked: target,
            CheckedAtUtc: nowUtc,
            ListedCount: listedCount,
            CheckedCount: checkedCount,
            SummaryText: summary,
            Outcomes: outcomes,
            ReturnedFromCache: false,
            ActionButtonLabel: "Check again");

        _listCache[target] = result;
        return result;
    }

    public void ClearInMemoryCacheOnQuit()
    {
        _listCache.Clear();
        _cachedPublicAddress = null;
    }
}
