# Ambysto Gate — behaviour specification (v1, macOS)

Product of the Ambysto Pro Suite (DNA: *measure first, change safely, always reversible*). Product id `gate`.

**Name:** Ambysto Gate ("Gate"), formerly Ambysto Guard (owner decision 2026-10-15). The app's identity and its stored data use the new name. The product id is `gate`; the Kit still lists the product as `guard` until its own rename ships.

## Terms used throughout

- **Gate app**: Gate's own menu-bar app. **Filter**: Gate's privileged network filter component.
- **Connecting app** (or *program*, §3): the app or tool that opens a connection.
- **Connection**: one new outgoing connection attempt; Gate decides once, when it starts.
- **Waiting connection**: a connection held by the filter until a decision (only while a prompt is open, §6).
- **Rule**: a stored decision (§7). **Trusted entry**: a rule Gate created itself from built-in trust (§8).

## 0. Purpose and user

Gate shows which app on the Mac talks to which destination, how much, and lets the user allow or block outgoing connections per app — without breaking the Mac and without nagging. Users: developers, creators and power users (often already running other suite apps) who want visibility first and control second.

**Principles (they decide every ambiguity below):**
1. **Measure before asking.** A fresh install watches silently and builds a picture; it does not interrogate the user on day one.
2. **Never break the Mac.** When Gate cannot decide safely, the connection goes through and Gate says so; nothing hangs forever.
3. **Every change is reversible.** Every rule change is journaled and can be undone; the whole rule set can be restored to any earlier point.
4. **Explain, don't scare.** Every prompt says who is connecting, where, how the app is signed, and what each choice does. No alarming language, no fake urgency.
5. **Private.** Gate sends nothing about the user anywhere on its own. Look-ups of destination names use the Mac's own resolver. The only exception is the outside look-ups of §17: off until the user turns them on after reading what is sent to whom, and run only when the user presses the button for each one.

## 1. Scope

**In v1:** outgoing connections only, decided when each new connection starts (not per packet); per-app activity and bandwidth; rules; block/allow lists; three modes (Watch, Ask, Lockdown); activity history; rule journal with undo; menu-bar presence; suite integration (license, Steady link); My network and outside look-ups started by the user (§17, built after v0.1).

**Not in v1 (do not build):** incoming-connection filtering (macOS has its own firewall for that); inspecting or modifying traffic content; VPN, proxy or DNS-server features (showing which DNS servers the Mac uses is §17); per-app bandwidth *limits* (only measurement); profiles/locations; malware scanning; reputation look-ups that run by themselves, and any decision based on a look-up result (look-ups the user starts are §17); regular-expression rules; Windows.

## 2. Platform constraints (behavioural consequences only)

- macOS 14 or later. Gate consists of a **menu-bar app** (runs as the user) and a **network filter component** installed through the system's extension mechanism (runs privileged, decides every connection). They talk over a private local channel; the filter accepts commands only from a correctly signed Gate app.
- Installing requires two system approvals by the user (allow the extension; allow content filtering). Gate must guide both, detect each state, and never pretend to be active when it is not.
- **One configuration per Mac.** Gate is installed once for the whole Mac; rules, lists, settings, Activity and the journal are system-wide. The macOS user who completes setup is the **Gate owner**: only the owner's Gate app can ask, change rules or settings. If another account opens Gate, it shows status only ("Gate is managed by <owner's account name>"), no Activity or rules, and changes nothing; that account's traffic is always allowed (step 4). Changing the owner in v1 means uninstalling and setting up again.
- Some operating-system traffic never reaches third-party filters. Gate must state this where users would assume total control (Lockdown mode, onboarding).
- Destination **names** are only known for some apps (those using the system's high-level networking), which hand the system the name with the connection; for others only the **IP address** is known. Gate never reads DNS replies or any traffic content. **Matching** uses only the name the system provides with that connection, or the IP. Gate also keeps a display cache (IP → names seen with earlier connections, kept 24 h) used **only to label** IP-only connections in prompts and Activity, never to match rules or lists. Everything that matches on names says so in the UI.
- Requires distribution signed with a Developer ID and notarized (Gate cannot ship before the suite's signing ticket lands).

## 3. Identity of an app ("program")

- A program is identified by its **code signature**, not its location:
  - signed by Apple or the App Store (TestFlight builds count as App Store) → its signing identifier;
  - signed with any certificate that carries a developer team identity (Developer ID, development builds from Xcode, enterprise or other team certificates) → its signing identifier **plus** that team identity, so rules survive rebuilds and moves, and another developer's app with the same identifier never matches;
  - unsigned, ad-hoc signed, or with an invalid signature → its file path.
- Consequences the user sees: moving or updating a signed app keeps its rules (and its trusted entry). When a signed app's signature becomes invalid, its earlier rules become **inactive, not deleted**: they stay listed under the program with a "signature problem" note, and the app is treated as a new, path-identified program. If the signature becomes valid again with the same identity, the inactive rules become active again automatically. The user can delete them at any time.
- Helpers and child tools are separate programs by default (each has its own identity). A rule can optionally **include child processes** of a program.
- Every location a program has been seen at is remembered and shown.
- Kernel-owned connections are always allowed and shown as "macOS kernel".
- A connection created by a system service on behalf of an app that has already quit is attributed to that service.

## 4. Modes

| Mode | What happens to a new connection with no matching rule | Default |
|---|---|---|
| **Watch** | Allowed silently; recorded in Activity; Gate *suggests* rules from what it saw | First 7 days after setup completes (configurable 0–30), then Gate asks the user whether to switch to Ask |
| **Ask** | Paused while the user is asked (§6) | After Watch, if the user agrees |
| **Lockdown** | Blocked. Only what is already allowed passes: loopback and DNS (if their settings are on), the allow list, and existing allow rules including trusted entries. macOS system services are still recognised and allowed (step 10); other built-in trust is **not** applied to programs that have no trusted entry yet | Off. Turning it on opens a confirmation that (a) says existing connections are not cut, other macOS users' traffic is not affected, and some OS traffic cannot be blocked, and (b) lists apps seen in the available Activity history (up to 7 days; 24 h in Free) that have no active stored allow rule ("always" or timed; disabled, Pro-in-Free, signature-inactive and "until quit" rules do not count) and would now be blocked, leaving out programs whose own rule blocks any destination (other users' apps and macOS system services are not listed) because they have no allow rule (for example apps allowed only by Watch or by "this connection only"), each pre-ticked (except tools on the §8 exclusion list, which are listed unticked) with "Create allow rules for ticked apps" (any destination, always, journaled). Unticked apps will be blocked |

- Rules always apply in every mode (a block rule blocks in Watch too).
- **Suggestions (built during Watch, step 13):** at most one suggestion per program, only for programs with no rule or trusted entry: **allow, any destination, always**. Exception: programs on the §8 exclusion list (shells, interpreters, network clients) get one suggestion per destination instead (allow that destination and port, always), for their 10 most frequent destinations. Gate never suggests blocks. Each suggestion shows how often and when the program connected. Suggestions stay in Rules › Suggested until accepted or dismissed, whatever mode is chosen; a dismissed suggestion does not come back for the same program (and destination).
- **End of Watch:** the period counts from the moment setup completes. When it ends, Gate shows one notification that opens a summary window ("Gate watched N apps for D days") listing its suggested rules, with three choices: **Review suggestions and switch to Ask** · **Switch to Ask now** · **Keep watching**. "Keep watching" asks again after another Watch period, at most three times, then stops asking (the mode can be switched from the menu at any time). Suggested rules are inactive until the user accepts them. A Watch period of 0 days means setup starts directly in Ask, and onboarding says so.
- **Pause** (menu): filtering off for 15 min / 1 h / until re-enabled; the menu-bar icon shows the paused state with a countdown. Quitting the app also stops filtering until next login, after a confirmation that says so.

## 5. Decision order for a new connection

Evaluated top to bottom; the first step that decides wins. Every decision records its step ("reason") in Activity.
1. Gate paused, or setup not complete → **allow**.
2. Kernel-owned connection, or a connection made by Gate itself (update check, list download, reverse look-up, an outside look-up the user started, §17) → **allow**, labelled "macOS kernel" or "Gate".
3. The connecting app has quit: if a system service owns the connection on its behalf, evaluate the connection as that service from step 4; if neither the connecting app nor an owning service still exists → **block** (no process could use it, so blocking cannot break anything). (A connection a service makes for an app that is still running belongs to the app.)
4. The process runs as **another human login account** (a macOS user account with its own home folder, other than the Gate owner) → **allow**. Root, system daemons, service accounts (such as `_www`) and the owner's own processes without a window (SSH sessions, scheduled jobs) are **not** covered here; they continue through the steps below like the owner's apps.
5. Loopback destination and the "Allow local loopback" setting is on → **allow**. (With the setting on, loopback cannot be filtered by rules; turning it off sends loopback through the steps below.)
6. DNS, meaning TCP or UDP to port 53, and the "Allow DNS" setting is on → **allow**. (Encrypted DNS over HTTPS or port 853 is ordinary traffic.)
7. Block list match → **block**.
8. Allow list match → **allow**. Lists always win over rules: a rule cannot allow a block-listed destination or block an allow-listed one.
9. Matching rule (user rules, trusted entries, accepted suggestions, temporary rules) → the winning rule's action (§7.3).
10. The program is a **macOS system service** (§8) without a "do not trust" mark → **allow** and create its trusted entry. This applies in every mode, including Lockdown.
11. Lockdown mode → **block**.
12. Built-in trust applies (§8: Apple-signed apps, apps installed before Gate, simulator apps) and the program has no "do not trust" mark → **allow** and create a trusted entry for that program (so the next connection matches at step 9 and the entry appears in Rules, also during Watch).
13. Watch mode → **allow**, record, and update suggestions.
14. The Gate app is not running, no user is logged in, the Gate owner's session is not the active one (fast user switching), or the screen is locked → **allow**, recorded as "allowed while nobody could be asked".
15. The program is in a post-timeout quiet period (§6) → the timeout action, recorded as "timed out". Creating a rule whose program is that program ends its quiet period.
16. Ask mode → **ask** (§6). If a prompt for this program is already open, the connection joins that program's waiting queue instead.

"Settings" in steps 5, 6 and 12 are the same switches listed in §8 (one list in Settings and onboarding). When a connection has both a name and an IP, rules and lists match either one, at the same tier.

In Free, steps 7 and 8 are skipped (lists are Pro).

**Quit vs. crash:** a deliberate Quit (menu, after confirmation) switches the filter off before the Gate app exits, so connections are decided at step 1 and recorded as "Gate paused" until the next login. If the Gate app stops for any other reason (crash, force quit, logout of its session), the filter **stays on**: rules, lists and Lockdown keep applying, and only asking is impossible (step 14). The Gate app is relaunched automatically after a crash.


## 6. Asking the user (connection prompt)

**Shows:** the connecting app's icon and name; "is connecting to <destination>" where destination is, in order of preference, the name provided with the connection, else the most recent name in the display cache for that IP (marked "seen earlier"), else the reverse name, else the IP (other known names in a tooltip); port and protocol; a signing badge (Apple / App Store / identified developer: <name> (Developer ID) / development build: <team name> (other team certificates) / ad-hoc / unsigned / signature problem) with details on click; the parent chain (up to 5 ancestors, stopping at the system's launch service); "N connections in the last hour" and "data used in the last hour" for this app, both from Activity. Expanding shows path, process id, command-line arguments, IP address, reverse name and time.

**Choices:** **Allow** · **Block**, plus options, collapsed by default:
- *Destination:* any destination (default) · only this destination and port. "This destination" stores the name **only if it was provided with the connection** (so it keeps matching if the IP changes); otherwise it stores the IP (never a display-cache or reverse name). Disabled when "this connection only" is selected. Protocol in rules created from a prompt is "any".
- *Include child processes* (checkbox, off by default): combinable with either destination choice; disabled when "this connection only" is selected.
- *For:* this connection only · until this app quits · always (default) · until a chosen clock time, from 1 minute to 23 h 59 min ahead (a time not in that window is rejected with an inline message). "Until a chosen time" is a Pro option: in Free it is shown disabled with a Pro label.
- The last used choices are remembered globally and preselected next time, unless unavailable (then "always" is preselected). If the connecting app's file was deleted while it runs, only "this connection only" and "until this app quits" are available and the latter is preselected.

**What each choice creates:**
- *This connection only*: no rule and no journal entry; the decision is recorded in Activity.
- *Until this app quits*: a temporary rule bound to that one running process (other running copies of the same program are not covered); it appears in Rules while the process lives, is journaled, and can be undone while it exists.
- *Always* / *until a time*: a stored, journaled rule.

**Timeout (principle 2):** the prompt shows the remaining time and what will happen at zero. The countdown (default 60 s, setting 15 s – 5 min) starts when the program's **first waiting connection arrives**, not when its prompt becomes visible, so no connection waits longer than the timeout plus 1 s even when prompts are stacked. At zero, all of that program's waiting connections receive the **timeout action** (default allow-once; setting: block-once), no rule is created, the prompt closes, and the events are recorded as "timed out". For the next **10 minutes** further connections of that program receive the same timeout action silently and are recorded the same way; the program shows a "needs review" mark in the menu and in Activity, from which the user can make a rule; the mark clears when a rule for that program is made or the user dismisses it. After 10 minutes the next connection prompts again.

**Changes while a prompt is open:** whenever rules, lists, mode or settings change (from the Rules window, an import, undo or restore, a suggestion being accepted, a rule expiring, or Pause), all waiting connections are re-evaluated at once. Those now decided are resolved and their prompt closes with a short note ("Decided by your rule"). The rest keep waiting with their original countdown. Pause resolves every waiting connection as allowed and closes all prompts.

**Children:** a child process with its own identity is a separate program and gets its own prompt, even while its parent's prompt is open. Answering a parent's prompt with "include child processes" re-evaluates the waiting queues of its descendants immediately.

**Presentation:** one prompt per program at a time. Prompts appear on all desktops and stack with a counter ("3 apps waiting"), earliest deadline on top. A prompt never takes keyboard focus by itself and has no default button. Keyboard shortcuts (A = Allow, B = Block, Return/Escape do nothing) work only after the user clicks the prompt or presses Gate's prompt shortcut (⌃⌥G) to focus it.

**Gate app unavailable:** if connections are waiting when the user deliberately quits, they are allowed and recorded as "Gate paused". If the Gate app stops for any other reason or its connection to the filter is lost, waiting connections are **allowed** (whatever the timeout action is, because nobody could answer) and recorded as "allowed while nobody could be asked".

**Several waiting connections:** a program's queue can hold connections to different destinations and from different running copies of the program. The prompt shows the earliest waiting connection, with "and N more destinations" (listed in the details). The queue has **one deadline** (first arrival + timeout) that never restarts. After any answer, every connection still waiting is re-evaluated; if some remain undecided, the same prompt stays open and moves on to the next one, with the remaining time.
- *Any destination* answers decide all waiting connections of that program (for "until this app quits": only those of the process shown; other copies stay waiting and the prompt says "another copy of <app> (process id N)").
- *Only this destination and port* creates a rule for that destination; the rest stay waiting.
- *This connection only* applies to all waiting connections to the same destination and port from the same process.

After an answer, all waiting connections of that program are re-evaluated against the new state.

**Apps that give up:** Gate cannot extend a connecting app's own connection timeout. If the app abandons a waiting connection before the answer, the connection is discarded and recorded as "app gave up"; the prompt stays open for the program's other waiting connections and for creating a rule.

**Wording:** prompts and all user-facing text never use alarming words ("threat", "danger", "malicious", "attack", "infected", "warning!" and similar); the build checks all strings against a fixed banned list: threat, threats, danger, dangerous, malicious, malware, attack, attacker, infected, infection, virus, hacker, compromised, warning!, urgent, immediately.

## 7. Rules

### 7.1 Content of a rule
Program (a program identity, **any program**, or **all programs inside a folder**); destination (any · exact name · a domain **including its subdomains** · IP address · IP range in CIDR or "from–to" form, IPv4 or IPv6); port (any or one 1–65535); protocol (any · TCP · UDP) — protocol **is** matched; action (allow/block); scope (app / app+children); duration (until quit / always / until time); origin (built-in trust, user, suggested-from-Watch, from review — when the user makes a rule from a "needs review" mark); enabled flag; created time; note (optional text).

### 7.2 Rules window
List grouped by program (icon, name, signer, paths), each rule as "destination:port — Allow/Block" plus duration and "+children" markers; filters: All, Mine, Trusted (built-in), Suggested, Recent (24 h), Disabled; search across program name, path, signer, destination, port, action; add, edit, duplicate, enable/disable, delete (with confirmation), "show paths". Trusted entries cannot be edited in place. Their "Edit" action is **"Make my own rule"**: it opens the rule editor prefilled with the entry, and saving creates a user rule with the user's changes **and** disables the trusted entry with a "do not trust" mark, as one journaled change (Undo reverses both). A neutral note says this may affect macOS features. So step 12 never adds a second entry beside the user's rule. Suggested rules (from Watch) can be accepted one by one or all at once.

### 7.3 Which rule wins
Candidates: the program's own rules, rules of any ancestor program that include child processes, folder rules whose folder contains the program, and "any program" rules — all enabled, unexpired, not inactive because of a signature problem, and not marked Pro in Free ("until quit" rules only for their own process, plus its descendants when the rule includes child processes). The winner is found by comparing, in this order, until one is better:
1. **Program:** own program > ancestor with children (nearer ancestor first) > folder (deeper folder first) > any program. What the user decided for this app overrides general rules; bulk policy that must override apps belongs in the lists (§9), which already win over all rules.
2. **Destination:** exact name or single IP address > a domain with subdomains or an IP range > any. Between two domains, the longer (more labels) wins; between two ranges, the narrower wins; a domain and a range of the same tier are equal here.
3. **Port:** a specific port > any port.
4. **Protocol:** a specific protocol > any.
5. **Action:** block beats allow.

Ancestors are followed up to (not including) the system's launch service.

### 7.4 Expiry and cleanup
"Until quit" rules live only while that process runs and are never saved. Timed rules are removed at their time (also if Gate was off; removal happens at next start) and the removal is listed under Gate events, so no expired rule is ever stored. "Clean up" removes rules for apps no longer on disk and for missing folders, after showing the exact list.

### 7.5 Journal and undo (principle 3)
- **Journaled (user changes):** every change the user makes or confirms — rules (add, edit, enable/disable, delete), lists, modes, settings (including trust switches and the timeout), accepted or dismissed suggestions, imports, cleanups, and rules created from the Lockdown confirmation. Each entry stores time, what changed, before and after.
- **Not journaled (Gate's own events):** trusted entries Gate creates, timed rules expiring, "until quit" rules ending, rules becoming inactive or active again because of a signature change. These appear in a separate "Gate events" list in the same window, for information only.
- **Undo** reverses the last *user* change; pressing it again keeps stepping back. There is no redo; Undo and Restore are themselves journaled changes, so they can be reversed by Restore. **Restore** returns the user-changed configuration to any recorded point, with a preview; Gate's own events after that point stay as they are (a trusted entry created later remains, disabled if its switch is off at the restored point; a timed rule whose time has passed is not brought back).
- Pause is not journaled. If the last change was a temporary rule that has already ended, Undo moves on to the change before it.
- The journal is kept 90 days (Pro); Free keeps only the last change, for Undo.

### 7.6 Import and export
Export to a readable file: all rules, or only "mine" (everything except trusted entries and unaccepted suggestions); temporary rules are never exported. Import shows what will be added and changed, then **merges** by default — a rule in the file matches an existing one when program, destination, port, protocol and scope are equal, and matched rules are updated — (an option replaces all "mine" rules instead); trusted entries and suggestions in the file are skipped, and applies as one journaled change; it never replaces trusted entries.

## 8. Built-in trust (defaults, each a setting shown in onboarding)

- **macOS system services** (step 10): a program is a system service when **all** of these hold: signed by Apple itself (not the App Store, not a developer), located on the read-only macOS system volume, not an app with its own window (not an app bundle), and not on the exclusion list below. No hand-made list is needed. Gate creates the service's trusted entry the first time it connects, in any mode including Lockdown, so the Mac keeps working. Entries are visible in Rules › Trusted and can be disabled or deleted with a neutral note that some macOS features may stop working.
- **Apple-signed apps:** programs signed by **Apple itself**; App Store apps are **not** included (they can still be trusted as "installed before Gate", otherwise they are asked about). Allowed — **except** the tools on the **exclusion list**, which follow normal rules because they run whatever scripts or commands they are given. The exclusion list cancels **every** kind of built-in trust (system service, Apple-signed, installed before Gate, simulator) whoever signed the tool. A tool is on the list when its executable file name (the last part of its path, case-insensitive), ignoring a trailing version number such as `3`, `3.12` or `5.34`, is one of: shells (sh, bash, zsh, dash, csh, tcsh, ksh), script interpreters (python, perl, ruby, php, tclsh, wish), the AppleScript runners (osascript, osacompile), automation runners (shortcuts, automator), and command-line network and transfer tools (curl, nc, ssh, scp, sftp, telnet, ftp, whois, nscurl, rsync, openssl, git). The list is shown in Settings.
- **Apps already installed before Gate:** when setup completes, Gate records the identities of signed app bundles in `/Applications` (including subfolders) and in each user's `~/Applications`, on internal disks whose install date (the date they were added) is before that moment **and** whose signature is valid. The recorded list holds each top-level app bundle **and every program inside it** (nested helper apps, XPC services, helper tools, login items) whose valid signature has the same team identity as the bundle (for an Apple-signed bundle: Apple). Code inside the bundle that is unsigned, broken or signed by a different team is not recorded. Each recorded program gets its own trusted entry when it first connects. Only programs on that recorded list get this trust, so an update made before the app first connects keeps it (identity is signature-based). Programs on external disks or disk images, and unsigned or broken-signature programs, are not trusted.
- **DNS traffic** and **local loopback**: allowed.
- Simulator apps for iOS development (programs running from the iOS Simulator's per-device folders): off by default (setting). Command-line tools outside an app bundle never receive "installed before Gate" trust.

**"Do not trust" marks:** when the user disables or deletes a trusted entry, Gate remembers a "do not trust" mark for that program, so steps 10 and 12 never re-create it; the program then follows the rest of the decision order like any other. The mark is shown in Rules › Trusted ("Not trusted by your choice") and is removed only when the user re-enables that entry or chooses "Restore built-in trust" (journaled). A user-made allow rule for the program does not remove the mark.

**Switches and their entries:** the switches are *Apple-signed apps*, *apps installed before Gate*, *simulator apps*, *DNS* and *local loopback* (the last two act at steps 5–6 and have no entries). macOS system services have **no switch**: their entries always exist, and each can only be disabled or deleted individually, with a neutral note. A program has **at most one** trusted entry, and the entry records **every switch the program qualifies for** (for example Safari: Apple-signed apps and apps installed before Gate). The entry is **active** while at least one of those switches is on and the user has not disabled it. Turning a switch **off** (one journaled change) makes entries inactive only where no other qualifying switch is on; those entries show "off by switch". Step 12 applies only through switches that are on, so it never re-creates or re-enables an entry that is inactive by switch. Turning a switch **on again** makes its entries active again, except those the user disabled (they carry a "do not trust" mark). Switches never create or remove "do not trust" marks. Re-enabling a single entry by hand while its switches are off is allowed: it clears the mark, and the entry becomes a user-enabled exception that stays active whatever the switches say until the user disables it again. A **trusted entry** is: that program, any destination, any port, any protocol, allow, always, app scope (no children).

## 9. Lists

Optional **allow list** and **block list**, each from a local file or an https address. Plain text, one entry per line; blank lines and lines starting with `#` are ignored; case-insensitive. Entries may be: exact name, `*.domain` (domain and all subdomains), IP, CIDR range, and an optional `:port` suffix (IPv6 with a port is written `[address]:port`). Block list wins over allow list. Remote lists refresh every 24 h (setting) and on demand; the last refresh time and entry count are shown; a list that fails to load keeps its last good copy and shows the error; on a first load that fails it is empty until it loads.

## 10. Activity (the measuring half)

- **Live view:** apps currently connecting, with destinations, ports, verdict and bytes in/out, updating every 2 s while visible.
- **History:** per app, per destination, per day: number of connections, verdicts (allowed / blocked / timed out-allowed / timed out-blocked / allowed-while-nobody-asked / Gate paused), bytes in/out. Raw events (kept 24 h) also store the decision step from §5; history aggregates them. Kept on the Mac only, 30 days (Free: 24 hours — see §13), capped at 500 MB (oldest data removed first).
- From any history row: create a rule ("Block this destination for this app", "Always allow this app") — journaled like any change.
- **Top talkers:** apps ranked by bytes and by number of destinations over 1 h / 24 h / 7 days.
- Activity never records content, only metadata (app, destination, port, protocol, time, verdict, byte counts).

## 11. Menu bar

Icon states: watching, asking, lockdown, paused (with countdown), problem (setup incomplete or filter not running). Menu: status line; current mode with switch; Pause; "N apps waiting" when prompts are open; "N apps need review" after timeouts; Activity; My network (§17, after v0.1); Rules; Settings; About; Quit; Uninstall. Optional mini-graph of current upload/download in the icon (setting, off by default).

## 12. Setup, problems and uninstall

- **Onboarding:** what Gate does and does not do → choose built-in trust defaults (all on except simulator apps) and the Watch period (default 7 days; 0 = start in Ask) → guided approvals with live state per step ("waiting for extension approval", "waiting for filter approval") → starts in Watch for the chosen period (or in Ask if 0) and says so.
- **Must run from the Applications folder;** offers to move itself.
- **Problem states** each with a one-line explanation and a fix button: extension not approved; filter not enabled; app cannot reach the filter (suggest restart); update requires restart.
- **Uninstall:** confirmation listing what will be removed (app, filter, rules, lists, settings, history, journal) → removes all of it → system asks for authentication where macOS requires it.
- **Updates:** checks the Ambysto release feed (no user data sent) and offers the download; never installs silently.

## 13. Suite integration and editions

- **Suite contracts owned by Ambysto Kit** (Gate implements them, does not define them): the license key format and verification (product `gate`), the suite signal by which Steady reports degraded quality, and the release feed format. Until a contract is published in the Kit, the dependent feature is built behind an interface and hidden (no Steady link, no update check, Pro unlockable only through the Kit's test path in debug builds).
- License: shared offline Ambysto key (product `gate`); verified locally.
- **Free:** Watch, Ask and Lockdown modes, rules, built-in trust, live Activity, history for 24 hours, undo of the last change, My network and outside look-ups (§17).
- **Pro:** history up to 30 days with top talkers (top talkers are Pro only), lists, timed rules, full journal with restore to any point, export/import, Steady link.
- **Steady link (Pro):** when Ambysto Steady is installed and reports degraded quality, Gate shows which apps were using the most bandwidth at that moment.
- No purchase reminder while the suite has no purchase page (launch uses gifted keys).
- After a Pro → Free change: timed rules and lists stay stored but inactive (marked "Pro"); history beyond 24 h is kept until its normal expiry but hidden.

## 14. Quality bars (measurable)

Measured on an Apple-silicon Mac with 8 GB of memory (M1 class), over 10-minute runs; decision time is measured inside the filter from receiving a connection to its decision.

- A new connection's decision adds ≤ 5 ms median and ≤ 50 ms at the 99th percentile when no prompt is needed.
- Filter component: ≤ 1% CPU and ≤ 60 MB memory at 200 connections per minute; app: ≤ 1% CPU idle, ≤ 80 MB.
- No connection waits longer than the prompt timeout (+1 s).
- Zero stored rules lost across app updates, reboots and Gate crashes ("until quit" rules live in the filter, so they survive a crash of the Gate app but not a reboot) (writes are atomic; a corrupt rule store is detected and the last good copy restored, never silently emptied).
- Every journaled change can be undone and verified by a test.

## 15. Edge cases (settled defaults)

- Screen locks, fast user switching or the owner logging out while connections are waiting: they are decided at once as "allowed while nobody could be asked" (step 14, never the timeout action), the prompt closes, no quiet period starts, and the programs are marked "needs review".
- Turning Lockdown off returns to the mode that was active before it.
- Watch chosen by hand after the first Watch period (or after Lockdown) has no end date and no end-of-Watch window; it lasts until the user changes mode. If the Watch length is changed so that the end date has already passed, the end-of-Watch window opens at once.
- The Lockdown confirmation has one "Turn on Lockdown" button; the mode change and the rules for ticked apps are one journaled change.
- Programs with a "do not trust" mark get no Watch suggestion. Excluded tools keep at most 10 pending suggestions; when one is accepted or dismissed, the next most frequent destination takes its place. "Accept all" is one journaled change.
- If bytes are dropped (§16.4), byte fields are hidden and top talkers rank by connections.
- The installed-before list is always recorded when setup completes, even if its switch is off; turning the switch on later uses that list. "Setup completes" means onboarding finished, both approvals granted and the filter active.
- "Signed by Apple itself" means Apple's own platform signature; Apple software signed with a Developer ID counts as an identified developer.
- Opening Gate by hand after Quit turns filtering back on immediately.
- "Keep watching" can be chosen at most 3 times after the first end-of-Watch window (4 windows in total).
- The remembered "until a chosen time" is a clock time; it is preselected again only if it is still 1 min to 23 h 59 min ahead, else "always". The Rules window uses the same window.
- If every waiting connection gave up before the deadline, the prompt stays until the deadline, then the quiet period and "needs review" mark start as for a timeout.
- If waiting connections were allowed because the Gate app crashed, those programs are marked "needs review" when it relaunches.
- A prompt cannot be closed without an answer (it can be moved); it closes only on an answer, a timeout or a re-evaluation.
- "Make a rule" from a "needs review" mark opens a sheet like the prompt: Allow/Block, destination, children, and "always" or "until a time"; the rule's origin is "from review".
- "Include child processes" exists only on program rules; it is disabled for folder and "any program" rules.
- Saving a rule (Rules window or prompt) whose program, destination, port, protocol and scope equal an existing rule's updates that rule (and enables it) instead of adding a duplicate; the Rules window says so before saving. Import updates every matching rule; only unaccepted suggestions are skipped.
- Name matching in rules is case-insensitive, ignores a trailing dot, and `*.domain` also matches the domain itself, as in lists (§9).
- A folder or "any program" block rule can block a macOS system service that has no entry yet (step 9 comes before step 10); the editor shows a neutral note about this.
- Undo: a change that involved a timed rule whose time has passed is skipped (it is never re-created); undoing "accept suggestion" returns the suggestion to Suggested; undoing "leave Watch" restores the original end date (and opens the end-of-Watch window at once if it has passed). Undo or Restore that turns Lockdown on shows no extra dialog; the Undo label and Restore preview name the mode change.
- While the owner account exists, other administrators get the status view only.
- Gate events are kept 90 days in both editions.
- The exclusion list is read-only in Settings.
- Clean up skips programs on volumes that are not mounted.
- "Restore built-in trust" on a deleted entry re-creates it at the program's next connection.
- If Gate is moved out of Applications after setup, the filter keeps applying and the app shows a problem state with "Move to Applications".
- Activity rows for other accounts, "macOS kernel" and Gate itself have no "create rule" actions.
- In Free, lists and timed rules are shown disabled with a Pro label.
- Clean up also removes trusted entries and marks of programs that are gone; a signed program is gone when none of its remembered locations holds code with its identity.
- Each list has one source; the remote refresh interval is 1 hour to 7 days (default 24 h). Blocked connections never notify; they appear in Activity.
- In Free, after Undo has reversed the last change, Undo is disabled until the next change.
- A rule made from an Activity row uses the provided name if there was one (else the IP), any port, any protocol, always.
- If the remembered "until a chosen time" is no longer valid, the prompt preselects "always".
- If the owner account is deleted, any administrator can run Uninstall (after admin authentication) but cannot change settings or rules.
- The banned-word list applies only to text Gate writes, never to destination names or user notes.
- If the end-of-Watch notification is missed, the menu-bar icon shows a mark and the window opens on the next menu open.
- A switch turned back on re-enables only the entries that switch disabled; entries with a "do not trust" mark stay disabled.
- "Restore built-in trust" is per program, from Rules › Trusted.
- Watch ends only if the mode is still Watch; a manual mode change during Watch cancels the end-of-Watch window. If the Mac was off or nobody was logged in when Watch ended, the window shows at the owner's next login. Changing the Watch length after setup moves the end date from the setup date.
- "Review suggestions and switch to Ask" switches to Ask immediately and opens Rules › Suggested.
- A suggestion stays until the user accepts or dismisses it, even if a rule for that program appears; accepting it then adds nothing that already exists.
- History shows "app gave up" as its own verdict.
- Pro → Free: the journal beyond the last change is kept but hidden until it ages out; Restore is disabled; Undo covers the last change only. Pro rules stay listed, marked Pro and not applied (§7.3).
- The Rules window adds "always" and "until a time" rules only; "until quit" comes only from a prompt.
- Folder rules include subfolders.
- "Pause until re-enabled" survives restarts. Quit's "until next login" means the owner's next login.
- The owner's Activity shows other accounts' traffic, labelled "other account"; it never appears in the Lockdown list or in suggestions.
- Dismissing a "needs review" mark does not end the 10-minute quiet period.
- Lists: invalid lines are skipped and the count of skipped lines is shown; local list files are reloaded on demand and at each refresh.
- Import merge updates action, duration, enabled state and note of matching rules; timed rules whose time has passed are skipped and counted.
- If the user declines to move Gate to Applications, setup stops with an explanation and a "Move to Applications" button; nothing is installed.
- The Steady link stays hidden until the Kit contract exists (§13).
- Undo works as a stack: it reverses the most recent change that has not been undone yet, and a Restore counts as an ordinary change that Undo can reverse. Undo entries are never undone themselves (there is no redo). Example: change A, change B, Restore to before A, then Undo gives back A and B; Undo again reverses B.
- When a change cannot be fully reversed because it involved a timed rule whose time has passed (or an "until quit" rule whose process ended), Undo reverses the rest of the change and never re-creates that rule. The change is skipped, and Undo moves to the one before, only when nothing else is left to reverse.
- If both the rule store and its last good copy are unreadable, both files are moved aside untouched (never overwritten), Gate starts with an empty configuration in Watch mode with no end date, and shows the problem state "rules could not be read".
- Import skips rules in the file that came from Watch suggestions (accepted or not), as it skips trusted entries, and counts them in the preview. "Only unaccepted suggestions are skipped" above refers to the rules already stored: an import never updates a stored, unaccepted suggestion.

## 16. Owner decisions (confirmed 2026-10-11)

1. Watch period default: **7 days** from setup (range 0–30, chosen in onboarding, §4).
2. Prompt timeout: **60 s, then allow once**, a 10-minute quiet period and a "needs review" mark (§6).
3. Free/Pro split: **as in §13**.
4. Bytes: the build **counts bytes** (§10). If byte counting breaks a §14 bar, v1 may ship with **connections only, no bytes**; the build reports the measured numbers before dropping bytes.

5. (2026-10-17) Users have a right to know their own network facts and what public lists say about their own address and about destinations. Gate shows them on request, after a note on what is sent and on the user's responsibility, and never acts on them (§17). Free; built after v0.1; look-ups go to public services, never to an Ambysto server.

Other defaults in this spec stand as written: Lockdown keeps earlier allows; lists beat rules; prompts never take focus, shortcut ⌃⌥G.

No open behaviour questions remain. A build session that finds a gap asks the spec owner, who edits this file; the build never decides behaviour on its own.

## 17. My network and outside look-ups (built after v0.1)

Gate shows the user their own network facts, and what public lists say about an address, when the user asks. It never acts on what it shows.

**My network window** (menu item "My network"; Free; Gate owner only, like Activity):
- *On this Mac* (nothing leaves the Mac; always shown): each active network interface with a plain name (Wi-Fi, Ethernet, VPN, …) and its local IPv4 and IPv6 addresses; the router address; the DNS servers the Mac uses, in the order it uses them, and which interface or VPN set each; whether a system proxy is set. Refreshed when the window opens and when the network changes.
- *Seen from outside* (outside look-up): the public IPv4 and IPv6 addresses the internet sees for this Mac ("Look up"), and once known, "Check public lists" for each. With a VPN or proxy active, the window says these are the addresses the services see (the VPN's or proxy's).

**Outside look-ups.** Three kinds: (a) the public address of this Mac; (b) public lists for this Mac's public address; (c) public lists for a destination, from the destination details of a prompt or of an Activity row ("Check public lists"). Kind (c) checks the IP address, and also the name when it was provided with the connection; names from the display cache are labels only and are not checked.
- **Off by default.** One setting, "Outside look-ups". Pressing any Look up or Check button while it is off, or turning it on in Settings, opens the responsibility note first.
- **Responsibility note** (written fresh, neutral; the banned-word list applies). It says:
  1. what is sent and to whom: for (a), the request shows this Mac's public address to the named service; for (b) and (c), the address or name checked goes to each named list service, through the DNS servers the Mac uses, which can also see it. Every service in use is named;
  2. Gate sends nothing else: no app names, no Activity, no identifiers;
  3. results come from those services, may be wrong or out of date, and are what each list reports, not a finding by Gate;
  4. the user decides what to do with a result, and is responsible for their use of the look-ups and for following each service's terms;
  5. look-ups can be turned off at any time in Settings.
  Buttons "Turn on look-ups" and "Not now", no default button. Turning on (and off) is a journaled setting change. The look-up the user pressed runs only after "Turn on look-ups".
- **Only on a press.** Each look-up runs when the user presses its button: never in the background, on a schedule, at start, or for new connections. One press checks one address (or one name) against every list service in use.
- **Results** show their time, the service names and, for lists, "On n of m lists checked" with each list's name and the reason that list gives, shown as the list's own text. A service that does not answer within 10 s is shown as "did not answer" and not counted in m; nothing is retried by itself. Results are kept in memory until Gate quits; pressing again within 1 hour shows the earlier result with its time and "Check again". They are never written to disk, exported, or added to Activity history.
- **Never used for decisions.** A result never changes a verdict, rule, list, suggestion, trusted entry or mode, is never matched, and never opens a prompt or notification. The prompt or Activity row keeps exactly the actions it already has.
- Private, loopback, link-local and other non-public addresses, and names ending in `.local`, cannot be checked: the button is disabled with "Local address: nothing to check".
- No internet connection: "Not connected to the internet; nothing was looked up."
- **Services:** a fixed set chosen in the build, never an Ambysto server; the user cannot add services in v1. Each must allow, by its terms, use from a desktop app at this volume without an account, and needs no key on the user's Mac. Settings lists them with a link to each one's terms. A service whose terms do not allow queries through the DNS servers the Mac currently uses (for example a large public resolver) is skipped and shown as "not used with your current DNS servers".
- Gate's look-up connections are Gate's own connections (§5 step 2): allowed in every mode, and shown in Activity labelled "Gate".
- Another account that opens Gate (status only, §2) sees neither the window nor any look-up.
