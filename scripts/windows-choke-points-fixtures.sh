#!/usr/bin/env bash
# Proves Gate's Windows tripwire:
# 1. A pass tree (every module-bound API inside its allowed module, plus comments) passes.
# 2. Every fail case (one forbidden or misplaced use each) fails on line 6.
# 3. windows/src itself passes.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
S="$ROOT/scripts/windows-choke-points.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS_DIR="$TMP/pass"
mkdir -p \
  "$PASS_DIR/Ambysto.Gate.Core/Store" \
  "$PASS_DIR/Ambysto.Gate.Core/Filter" \
  "$PASS_DIR/Ambysto.Gate.Core/Licensing" \
  "$PASS_DIR/Ambysto.Gate.App"

cat > "$PASS_DIR/Ambysto.Gate.Core/Store/StoreFile.cs" <<'EOF'
// MoveFileExW allowed only here
namespace Ambysto.Gate.Core.Store;
public sealed class StoreFile {
    // File.Delete("comment only");
    internal static bool Replace(string a, string b) => MoveFileExW(a, b, 0x9);
}
EOF

cat > "$PASS_DIR/Ambysto.Gate.Core/Filter/UserModeConnectionMonitor.cs" <<'EOF'
namespace Ambysto.Gate.Core.Filter;
public sealed class UserModeConnectionMonitor {
    internal static uint ReadTcp(nint p, ref int sz) => GetExtendedTcpTable(p, ref sz, false, 2, 4, 0);
    internal static uint ReadUdp(nint p, ref int sz) => GetExtendedUdpTable(p, ref sz, false, 2, 1, 0);
}
EOF

cat > "$PASS_DIR/Ambysto.Gate.Core/Filter/DisplayNameCache.cs" <<'EOF'
namespace Ambysto.Gate.Core.Filter;
public sealed class DisplayNameCache {
    public IReverseResolver? Resolver { get; set; }
}
EOF

cat > "$PASS_DIR/Ambysto.Gate.Core/Licensing/LoginItem.cs" <<'EOF'
namespace Ambysto.Gate.Core.Licensing;
public sealed class LoginItem {
    public void Write(Microsoft.Win32.RegistryKey k) {
        k.SetValue("Ambysto Gate", "x");
        k.DeleteValue("Ambysto Gate");
    }
}
EOF

cat > "$PASS_DIR/Ambysto.Gate.App/SystemLauncher.cs" <<'EOF'
namespace Ambysto.Gate.App;
internal static class SystemLauncher {
    internal static void Open() {
        _ = Windows.System.Launcher.LaunchUriAsync(null!);
        _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo());
    }
}
EOF

cat > "$PASS_DIR/Ambysto.Gate.App/GlobalHotKeyController.cs" <<'EOF'
namespace Ambysto.Gate.App;
internal sealed class GlobalHotKeyController {
    internal static bool Reg(nint h) => RegisterHotKey(h, 1, 0x4003, 0x47) && UnregisterHotKey(h, 1);
}
EOF

bad=0
"$S" "$PASS_DIR" >/dev/null || { echo "WRONG: pass tree failed"; "$S" "$PASS_DIR"; bad=1; }

FAIL_CASES=(
  'fw-policy|Ambysto.Gate.Core/Filter/FilterEngine.cs|INetFwPolicy2? fw = null;'
  'netsh-cmd|Ambysto.Gate.Core/Filter/FilterEngine.cs|var s = "netsh advfirewall";'
  'wfp-add|Ambysto.Gate.Core/Filter/FilterEngine.cs|FwpmFilterAdd0(0, 0, 0, out _);'
  'wfp-open|Ambysto.Gate.Core/Filter/FilterEngine.cs|FwpmEngineOpen0(0, 0, 0, 0, out _);'
  'tcp-estats-set|Ambysto.Gate.Core/Filter/UserModeConnectionMonitor.cs|SetPerTcpConnectionEStats(0, 0, 0, 0, 0, 0);'
  'file-delete|Ambysto.Gate.Core/Store/StoreFile.cs|File.Delete("a");'
  'dir-delete|Ambysto.Gate.Core/Store/StoreFile.cs|Directory.Delete("a", true);'
  'fileinfo|Ambysto.Gate.Core/Store/InstalledBeforeScanner.cs|var f = new FileInfo("a");'
  'dirinfo|Ambysto.Gate.Core/Store/InstalledBeforeScanner.cs|var d = new DirectoryInfo("a");'
  'process-kill|Ambysto.Gate.Core/Filter/FilterEngine.cs|proc.Kill();'
  'terminate-proc|Ambysto.Gate.Core/Filter/FilterEngine.cs|TerminateProcess(h, 0);'
  'runas|Ambysto.Gate.App/SystemLauncher.cs|var v = "runas";'
  'movefileex-misplaced|Ambysto.Gate.Core/Store/RuleStore.cs|MoveFileExW("a", "b", 1);'
  'tcptable-misplaced|Ambysto.Gate.Core/Decision/DecisionEngine.cs|GetExtendedTcpTable(0, ref sz, false, 2, 4, 0);'
  'displaycache-in-decision|Ambysto.Gate.Core/Decision/DecisionEngine.cs|DisplayNameCache? c = null;'
  'reg-write-misplaced|Ambysto.Gate.App/Program.cs|key.SetValue("a", "b");'
  'process-start-misplaced|Ambysto.Gate.Core/Network/OutsideLookupService.cs|Process.Start("curl.exe");'
  'hotkey-misplaced|Ambysto.Gate.App/Program.cs|RegisterHotKey(0, 1, 0, 0);'
)

n=0
for spec in "${FAIL_CASES[@]}"; do
  n=$((n + 1))
  name="${spec%%|*}"
  rest="${spec#*|}"
  rel="${rest%%|*}"
  code="${rest#*|}"
  case_dir="$TMP/fail/$name"
  mkdir -p "$(dirname "$case_dir/$rel")"
  printf '// line 1\n// line 2\n// line 3\n// line 4\nnamespace Test {\n    %s\n}\n' "$code" > "$case_dir/$rel"
  if out=$("$S" "$case_dir"); then
    echo "WRONG: $name passed"
    bad=1
  elif echo "$out" | grep -E '^/' | grep -vqE ':6:'; then
    echo "WRONG: $name failed on another line"
    echo "$out"
    bad=1
  fi
done

"$S" >/dev/null || { echo "WRONG: windows/src fails"; "$S"; bad=1; }
[ "$bad" = 0 ] && echo "PASS: pass tree passes, $n of $n fail cases fail on line 6, windows/src passes" || { echo "FAIL"; exit 1; }
