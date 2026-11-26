using System;

namespace Ambysto.Gate.Core.Filter;

public sealed record OwnerAccount(
    string UserSid,
    string AccountName);

public sealed record PeerIdentity(
    string UserSid,
    string AccountName,
    bool IsSignedGateApp,
    bool IsAdministrator = false,
    bool IsAdminAuthenticated = false);

public enum AuthorizationVerdict
{
    RejectedInvalidSignature,
    OwnerFullAccess,
    StatusOnlyNonOwner,
    DeletedOwnerAdminUninstallAllowed,
    RejectedForbiddenCommand,
}

public sealed record AuthorizationResult(
    AuthorizationVerdict Verdict,
    string? StatusMessage = null)
{
    public bool IsAllowed => Verdict is
        AuthorizationVerdict.OwnerFullAccess or
        AuthorizationVerdict.StatusOnlyNonOwner or
        AuthorizationVerdict.DeletedOwnerAdminUninstallAllowed;
}

/// <summary>
/// SPEC §2 &amp; §15 lines 238 &amp; 251:
/// Authorizes local IPC commands between the Gate app and the filter service.
/// </summary>
public static class ChannelAuthorizer
{
    public const string CommandStatus = "Status";
    public const string CommandCompleteSetup = "CompleteSetup";
    public const string CommandUninstall = "Uninstall";

    public static AuthorizationResult Authorize(
        PeerIdentity peer,
        OwnerAccount? owner,
        bool ownerAccountExistsOnSystem,
        string commandKind)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(commandKind);

        if (!peer.IsSignedGateApp)
        {
            return new AuthorizationResult(
                Verdict: AuthorizationVerdict.RejectedInvalidSignature,
                StatusMessage: "Caller is not a validly signed Ambysto Gate application.");
        }

        // Before setup completes, or when the owner account matches, full access is granted
        if (owner is null || string.Equals(peer.UserSid, owner.UserSid, StringComparison.OrdinalIgnoreCase))
        {
            return new AuthorizationResult(AuthorizationVerdict.OwnerFullAccess);
        }

        string statusLine = $"Gate is managed by {owner.AccountName}";

        // SPEC §15 line 251: If the owner account is deleted, any administrator can run Uninstall
        // (after admin authentication) but cannot change settings or rules.
        if (!ownerAccountExistsOnSystem &&
            string.Equals(commandKind, CommandUninstall, StringComparison.OrdinalIgnoreCase) &&
            peer.IsAdministrator &&
            peer.IsAdminAuthenticated)
        {
            return new AuthorizationResult(
                Verdict: AuthorizationVerdict.DeletedOwnerAdminUninstallAllowed,
                StatusMessage: statusLine);
        }

        // SPEC §2 & §15 line 238: While the owner account exists (or for any non-Uninstall command),
        // other accounts (including other administrators) get the status view only.
        if (string.Equals(commandKind, CommandStatus, StringComparison.OrdinalIgnoreCase))
        {
            return new AuthorizationResult(
                Verdict: AuthorizationVerdict.StatusOnlyNonOwner,
                StatusMessage: statusLine);
        }

        return new AuthorizationResult(
            Verdict: AuthorizationVerdict.RejectedForbiddenCommand,
            StatusMessage: statusLine);
    }
}
