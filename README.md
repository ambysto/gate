# Ambysto Gate

Windows does not show you which apps connect to the internet, or where. Gate shows which app connects to which destination, keeps
per-app rules you set in three modes (Watch, Ask and Lockdown), and explains each connection prompt in plain words. This
repository holds the Windows app (Windows 11 24H2 or later, x64). The specification in [`docs/spec/`](docs/spec/) was written for
the Mac app first and describes the full product; the Windows app implements part of it.

**What the Windows app does today (a preview):** it reads the outbound connections your PC opens through a read-only, user-mode
observer (no administrator rights, no UAC prompt) and applies your rules and mode to them to show what Gate would allow or block.
It does not block anything yet: it touches neither Windows Firewall nor the Windows Filtering Platform, and a "Block" answer or
Lockdown stops no connection. It records the real connections it sees in its own store on this PC; two demo options
(`--demo-prompts`, `--demo-watch`) let you try the prompts and the end-of-Watch suggestions with simulated connections instead.

- **Watch first:** a fresh install watches silently and builds a picture of what connects where, then suggests rules.
- **Per-app rules** in three modes, with a prompt that explains each choice.
- **A journal** records rule changes, so the engine can undo them.

## Free and Pro

Gate is open source and free to use. The specification (section 13 of [`docs/spec/SPEC.md`](docs/spec/SPEC.md)) makes Watch, Ask
and Lockdown, rules, built-in trust, live Activity, 24 hours of history and undo of the last change free, and makes longer history
with top talkers, allow and block lists, timed rules, the full journal with restore to any point, rule export and import and the
Steady link Pro. A licence key switches the edition; you enter it in About. Pro is paid only if you are happy to pay: "We only
charge when you are happy to pay."

Where the Pro code lives, honestly:

- All of it is in this repository, as edition checks in the rule engine and the store, switched on by the licence key check. The
  key is verified offline. Like any check in open source code, it can be edited out of your own build; what a licence gets you is
  the signed build, updates and support, and it is paid on trust.
- The Windows preview has controls for few of these features: the prompt offers "until a chosen time" (Pro) but does not take
  the time yet, and there is no control for lists, top talkers, restore to any point, rule export and import or the Steady link
  (the engine code for most of them exists). They arrive with later versions.

A signed build comes through the normal download and licence route on https://gate.ambysto.com/ .

## Build

You need Windows 11 and the .NET 10 SDK, with Visual Studio or the `dotnet` command line.

```sh
dotnet build windows/Ambysto.Gate.slnx -c Release
dotnet test windows/Ambysto.Gate.slnx -c Release --filter "TestCategory!=Console&TestCategory!=Admin&TestCategory!=ProDebug"
```

The Console test suite needs an interactive session, so the command above leaves it out.

The app depends on three packages of the Ambysto Kit (`Ambysto.Kit.License`, `Ambysto.Kit.Process`, `Ambysto.Kit.Safety`) by exact
version, from nuget.org. The Kit source is at https://github.com/ambysto/ambysto-kit .

## Safety rules

- Gate changes no Windows setting and no firewall rule and ends no process; the one launcher (`SystemLauncher.cs`) opens web pages and starts a program only when you ask.
- Rule changes are recorded in a journal, and the engine can undo the last one.
- The store, the history and the journal stay on this PC, with no telemetry. Gate asks your system's resolver for the name of each
  destination address it sees, "Check for Updates" fetches a version file from gate.ambysto.com when you click it, and that is all it sends: the
  "Look up public address" button in My network contacts no service in this preview (the transport is not wired in yet). No call
  goes to an Ambysto server except the update check.

## Contributing

Issues and pull requests are welcome. A change to what Gate may do (the decision order, what may be written) must update
`docs/spec/` in the same pull request. `scripts/windows-choke-points.sh` lists the APIs the code may not use (a tripwire).

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). For the "Ambysto" name and logo, see [TRADEMARK.md](TRADEMARK.md).
