using System;
using System.Collections.Generic;
using System.Linq;
using Ambysto.Gate.Core.AppModel;
using Ambysto.Gate.Core.Decision;
using Ambysto.Gate.Core.Filter;
using Ambysto.Gate.Core.Identity;
using Ambysto.Gate.Core.Licensing;
using Ambysto.Gate.Core.Modes;
using Ambysto.Gate.Core.Network;
using Ambysto.Gate.Core.Rules;
using Ambysto.Gate.Core.Store;
using Ambysto.Gate.Core.Trust;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Ambysto.Gate.App;

public sealed partial class MainWindow : Window
{
    private readonly GateRuntime _runtime;
    private RulesFilterTab _currentRulesTab = RulesFilterTab.All;
    private bool _suppressSettingsCallbacks;

    internal MainWindow(GateRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        InitializeComponent();

        string iconPath = System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "AmbystoGate.ico");
        if (System.IO.File.Exists(iconPath))
        {
            try
            {
                AppWindow.SetIcon(iconPath);
                AboutLogoImage.Source = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(iconPath));
            }
            catch (Exception)
            {
            }
        }

        ExclusionListText.Text = string.Join(", ", ExclusionList.AllNames);
        RefreshView(DateTimeOffset.UtcNow);
    }

    internal void NavigateToSection(string section)
    {
        string s = section.Trim().ToLowerInvariant();
        ActivitySection.Visibility = s == "activity" ? Visibility.Visible : Visibility.Collapsed;
        RulesSection.Visibility = s == "rules" ? Visibility.Visible : Visibility.Collapsed;
        ModesSection.Visibility = s == "modes" ? Visibility.Visible : Visibility.Collapsed;
        MyNetworkSection.Visibility = (s is "my-network" or "mynetwork" or "network")
            ? Visibility.Visible
            : Visibility.Collapsed;
        SettingsSection.Visibility = s == "settings" ? Visibility.Visible : Visibility.Collapsed;
        AboutSection.Visibility = s == "about" ? Visibility.Visible : Visibility.Collapsed;

        RefreshView(DateTimeOffset.UtcNow);
    }

    internal void RefreshView(DateTimeOffset nowUtc)
    {
        GateController ctrl = _runtime.Controller;
        MenuStatusModel status = ctrl.GetMenuStatus(nowUtc);

        EditionBadgeText.Text = _runtime.Entitlements.CurrentEdition == GateEdition.Pro
            ? "Pro Edition"
            : "Free Edition";
        StatusBannerText.Text = status.StatusLine;
        UndoButton.IsEnabled = ctrl.Store.Journal.CanUndo(ctrl.Store.Edition);
        PauseToggleButton.Content = status.IsPaused ? "Resume Filtering" : "Pause (15 min)";

        // Activity
        IReadOnlyList<ActivityHistoryRow> history = ctrl.Activity.GetHistoryRows(ctrl.Store.Edition, nowUtc);
        ActivitySummaryText.Text = $"{history.Count} destination row(s) in visible history";
        ActivityListView.ItemsSource = history
            .Take(100)
            .Select(r => $"{r.AccountLabel} → {r.DisplayDestination} ({r.ConnectionCount} conn, {r.AllowedCount} allowed, {r.BlockedCount} blocked)")
            .ToList();

        // Rules & Journal
        IReadOnlyList<Rule> filteredRules = ctrl.GetFilteredRules(_currentRulesTab, RulesSearchBox?.Text, nowUtc);
        RulesListView.ItemsSource = filteredRules
            .Select(r => $"{r.Program} → {r.Destination.CanonicalString}:{(r.Port?.ToString() ?? "*")} — {r.Action} ({r.Duration.Kind}, {r.Origin})")
            .ToList();

        IReadOnlyList<JournalEntry> journal = ctrl.Store.Journal.GetVisibleEntries(ctrl.Store.Edition, nowUtc);
        JournalListView.ItemsSource = journal
            .OrderByDescending(j => j.TimestampUtc)
            .Select(j => $"[{j.TimestampUtc:HH:mm:ss}] {j.Summary}{(j.IsUndone ? " (undone)" : string.Empty)}")
            .ToList();

        // Modes & Lockdown
        EndOfWatchBannerText.Text = ctrl.Store.EndOfWatchWindowOpen
            ? $"End of Watch reached ({ctrl.Store.Suggestions.GetPendingSuggestions().Count} suggested rule(s) ready)."
            : $"Current mode: {ctrl.Store.Mode}";

        IReadOnlyList<LockdownCandidate> candidates = ctrl.GetLockdownCandidates(nowUtc);
        LockdownCandidatesListView.ItemsSource = candidates
            .Select(c => $"{(c.IsPreTicked ? "[✓]" : "[ ]")} {c.ExecutableName} ({c.Path})")
            .ToList();

        // My Network (§17)
        if (MyNetworkSection.Visibility == Visibility.Visible)
        {
            RefreshMyNetworkSection();
        }

        // Settings
        _suppressSettingsCallbacks = true;
        try
        {
            GateSettings set = ctrl.Store.Settings;
            AllowLoopbackCheck.IsChecked = set.AllowLoopback;
            AllowDnsCheck.IsChecked = set.AllowDns;
            TrustPlatformCheck.IsChecked = set.TrustPlatformSignedApps;
            TrustInstalledBeforeCheck.IsChecked = set.TrustInstalledBeforeGate;
            TrustSimulatorCheck.IsChecked = set.TrustSimulatorApps;
            OutsideLookupsSettingCheck.IsChecked = set.OutsideLookupsEnabled;
        }
        finally
        {
            _suppressSettingsCallbacks = false;
        }
    }

    private void RefreshMyNetworkSection()
    {
        LocalNetworkFacts facts = MyNetworkInspector.InspectLocalNetwork();
        var lines = new List<string>();
        foreach (LocalInterfaceFacts nic in facts.Interfaces)
        {
            string v4 = nic.IPv4Addresses.Count > 0
                ? string.Join(", ", nic.IPv4Addresses.Select(x => x.CanonicalString))
                : "none";
            string v6 = nic.IPv6Addresses.Count > 0
                ? string.Join(", ", nic.IPv6Addresses.Select(x => x.CanonicalString))
                : "none";
            lines.Add($"• {nic.KindLabel} ({nic.Name}): IPv4 {v4} · IPv6 {v6}");
        }

        lines.Add($"Router: {facts.PrimaryRouterAddress?.CanonicalString ?? "none"}");
        if (facts.DnsServers.Count > 0)
        {
            lines.Add("DNS servers (in order): " + string.Join(
                ", ",
                facts.DnsServers.Select(d => $"{d.Address.CanonicalString} ({d.InterfaceName})")));
        }
        else
        {
            lines.Add("DNS servers: none");
        }

        lines.Add(facts.SystemProxy.IsEnabled
            ? $"System proxy: {facts.SystemProxy.ProxyServer}"
            : "System proxy: off");

        if (facts.VpnOrProxyNotice is { } vpnNotice)
        {
            lines.Add(vpnNotice);
        }

        LocalNetworkFactsText.Text = string.Join("\n", lines);

        OutsideLookupService lookups = _runtime.Controller.OutsideLookups;
        if (lookups.IsResponsibilityNoteOpen)
        {
            ResponsibilityNoteModel note = OutsideLookupService.BuildResponsibilityNote();
            ResponsibilityNoteText.Text = string.Join("\n\n", note.Paragraphs);
            ResponsibilityNoteText.Visibility = Visibility.Visible;
            TurnOnLookupsButton.Visibility = Visibility.Visible;
            NotNowLookupsButton.Visibility = Visibility.Visible;
        }
        else
        {
            ResponsibilityNoteText.Visibility = Visibility.Collapsed;
            TurnOnLookupsButton.Visibility = Visibility.Collapsed;
            NotNowLookupsButton.Visibility = Visibility.Collapsed;
        }
    }

    private void OnNavActivityClick(object sender, RoutedEventArgs e) => NavigateToSection("activity");
    private void OnNavRulesClick(object sender, RoutedEventArgs e) => NavigateToSection("rules");
    private void OnNavModesClick(object sender, RoutedEventArgs e) => NavigateToSection("modes");
    private void OnNavMyNetworkClick(object sender, RoutedEventArgs e) => NavigateToSection("my-network");
    private void OnNavSettingsClick(object sender, RoutedEventArgs e) => NavigateToSection("settings");
    private void OnNavAboutClick(object sender, RoutedEventArgs e) => NavigateToSection("about");

    private async void OnStarOnGitHubClick(object sender, RoutedEventArgs e)
    {
        try
        {
            _ = await SystemLauncher.OpenWebPageAsync(new Uri("https://github.com/ambysto/gate"));
        }
        catch (Exception)
        {
        }
    }

    private async void OnOpenWebsiteClick(object sender, RoutedEventArgs e)
    {
        try
        {
            _ = await SystemLauncher.OpenWebPageAsync(new Uri("https://gate.ambysto.com/"));
        }
        catch (Exception)
        {
        }
    }

    private async void OnBuyCoffeeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            _ = await SystemLauncher.OpenWebPageAsync(new Uri("https://buymeacoffee.com/ambysto"));
        }
        catch (Exception)
        {
        }
    }

    private void OnUndoClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.Store.Undo(nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnPauseToggleClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        if (_runtime.Controller.Store.Pause.IsPausedAt(nowUtc))
        {
            _runtime.Controller.Engine.Resume(nowUtc);
        }
        else
        {
            _runtime.Controller.Engine.Pause(PauseState.Until(nowUtc.AddMinutes(15)), nowUtc);
        }

        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnRulesTabAllClick(object sender, RoutedEventArgs e)
    {
        _currentRulesTab = RulesFilterTab.All;
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnRulesTabMineClick(object sender, RoutedEventArgs e)
    {
        _currentRulesTab = RulesFilterTab.Mine;
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnRulesTabTrustedClick(object sender, RoutedEventArgs e)
    {
        _currentRulesTab = RulesFilterTab.Trusted;
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnRulesTabSuggestedClick(object sender, RoutedEventArgs e)
    {
        _currentRulesTab = RulesFilterTab.Suggested;
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnRulesTabDisabledClick(object sender, RoutedEventArgs e)
    {
        _currentRulesTab = RulesFilterTab.Disabled;
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnAcceptAllSuggestionsClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.Store.AcceptAllSuggestions(nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnRulesSearchTextChanged(object sender, TextChangedEventArgs e) =>
        RefreshView(DateTimeOffset.UtcNow);

    private void OnSwitchWatchClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.Store.ChooseMode(GateMode.Watch, nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnSwitchAskClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.Store.ChooseMode(GateMode.Ask, nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnTurnOnLockdownClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        IReadOnlyList<LockdownCandidate> candidates = _runtime.Controller.GetLockdownCandidates(nowUtc);
        IEnumerable<ProgramIdentity> ticked = candidates.Where(c => c.IsPreTicked).Select(c => c.Program);
        _runtime.Controller.Store.ConfirmLockdown(ticked, nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnTurnOffLockdownClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.Store.TurnOffLockdown(nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private async void OnLookupPublicIpClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        PublicAddressLookupResult? res = await _runtime.Controller.OutsideLookups.PressLookupPublicAddressAsync(nowUtc);
        if (res is not null)
        {
            OutsideLookupsStatusText.Text = res.ErrorBanner
                ?? (res.DidNotAnswer
                    ? $"{res.ServiceName}: {OutsideLookupService.DidNotAnswerLabel}"
                    : $"Public IPv4: {res.PublicIPv4?.CanonicalString ?? "none"} · IPv6: {res.PublicIPv6?.CanonicalString ?? "none"} (via {res.ServiceName})");
        }

        RefreshMyNetworkSection();
    }

    private async void OnConfirmTurnOnLookupsClick(object sender, RoutedEventArgs e)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        await _runtime.Controller.OutsideLookups.ConfirmTurnOnLookupsAsync(nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnCancelTurnOnLookupsClick(object sender, RoutedEventArgs e)
    {
        _runtime.Controller.OutsideLookups.CancelResponsibilityNote();
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnTrustSettingToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressSettingsCallbacks)
        {
            return;
        }

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        GateSettings updated = _runtime.Controller.Store.Settings with
        {
            AllowLoopback = AllowLoopbackCheck.IsChecked == true,
            AllowDns = AllowDnsCheck.IsChecked == true,
            TrustPlatformSignedApps = TrustPlatformCheck.IsChecked == true,
            TrustInstalledBeforeGate = TrustInstalledBeforeCheck.IsChecked == true,
            TrustSimulatorApps = TrustSimulatorCheck.IsChecked == true,
        };
        _runtime.Controller.Store.UpdateSettings(updated, nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnOutsideLookupsSettingChecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSettingsCallbacks)
        {
            return;
        }

        _runtime.Controller.OutsideLookups.RequestTurnOnInSettings();
        NavigateToSection("my-network");
    }

    private void OnOutsideLookupsSettingUnchecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSettingsCallbacks)
        {
            return;
        }

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        _runtime.Controller.OutsideLookups.TurnOffLookups(nowUtc);
        _runtime.Controller.Service.SaveToDisk(nowUtc);
        RefreshView(nowUtc);
    }

    private void OnActivateLicenseClick(object sender, RoutedEventArgs e)
    {
        bool ok = _runtime.Entitlements.TryActivateKey(LicenseKeyBox.Text);
        LicenseFeedbackText.Text = ok
            ? $"Activated Pro for {_runtime.Entitlements.ActiveLicense?.Licensee}"
            : (_runtime.Entitlements.LastRefusalReason ?? "Could not activate license key.");
        RefreshView(DateTimeOffset.UtcNow);
    }

    private void OnDeactivateLicenseClick(object sender, RoutedEventArgs e)
    {
        _runtime.Entitlements.DeactivateToFree();
        LicenseFeedbackText.Text = "Switched to Free edition. Pro rules and history stay stored.";
        RefreshView(DateTimeOffset.UtcNow);
    }

    private async void OnCheckUpdatesClick(object sender, RoutedEventArgs e)
    {
        string feedUrl = UpdateChecker.DefaultFeedUrl;
#if DEBUG
        if (!string.IsNullOrWhiteSpace(_runtime.Options.DebugUpdateQaUrl))
        {
            feedUrl = _runtime.Options.DebugUpdateQaUrl;
        }
#endif
        UpdateCheckResult res = await UpdateChecker.CheckAsync("0.1.0", feedUrl);
        if (res.ErrorMessage is not null)
        {
            UpdateStatusText.Text = $"Update check could not complete: {res.ErrorMessage}";
        }
        else if (res.IsUpdateAvailable)
        {
            UpdateStatusText.Text = $"Update available: {res.LatestVersion} ({res.DownloadUrl})";
        }
        else
        {
            UpdateStatusText.Text = "Ambysto Gate is up to date (0.1.0).";
        }
    }
}
