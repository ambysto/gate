#!/usr/bin/env bash
# Gate's tripwire for Windows (intent "Constraints"; CLAUDE.md safety rules).
# Fails when windows/src names a forbidden API anywhere, or a module-bound API outside its allowed file/folder.
# Usage: scripts/windows-choke-points.sh [source-dir]   (default: windows/src; paths below are relative to it)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${1:-$ROOT/windows/src}"
[ -d "$SRC" ] || { echo "FAIL: no source folder $SRC"; exit 1; }
INCLUDES=(--include='*.[cC][sS]' --include='*.[xX][aA][mM][lL]')

FORBIDDEN=(
  # Firewall / WFP / packet-mutation APIs are banned across the codebase (safety rule: never modify host/VM firewall)
  '\bINetFw(Policy2|Rule|Rules|Mgr|Profile)[A-Za-z0-9_]*\b|\bHNetCfg\.Fw[A-Za-z0-9_]*\b'
  '\bnetsh\b|\badvfirewall\b'
  '\bFwpm(EngineOpen|FilterAdd|SubLayerAdd|CalloutAdd|ProviderAdd)[A-Za-z0-9_]*\b'
  '\bSetPerTcp(6)?ConnectionEStats\b|\bSetTcpEntry\b'
  # File.Delete / Directory.Delete / FileInfo / DirectoryInfo are banned (atomic replacement lives in StoreFile.cs)
  '\b(File|Directory|FileSystem)\.Delete[A-Za-z]*\b'
  '\b(FileInfo|DirectoryInfo|FileSystemInfo)\b'
  '\bSHFileOperation[A-Za-z]*\b|\bSHEmptyRecycleBin[A-Za-z]*\b'
  '\bFileOptions\.DeleteOnClose\b|\bFILE_FLAG_DELETE_ON_CLOSE\b'
  # Process termination / elevation / shell execution
  '\.Kill\s*\(|\bTerminateProcess\b|\bEndTask\b|\bWM_QUIT\b|\bCreateProcess[A-Za-z]*\b|\bShellExecute[A-Za-z]*\b|\bWinExec\b'
  '"[Rr][Uu][Nn][Aa][Ss]"'
  # Names hidden behind using static or an alias
  '\busing\s+static\s+(System\.IO\.(File|Directory|FileInfo|DirectoryInfo)|System\.Diagnostics\.Process|Microsoft\.VisualBasic|Windows\.System\.Launcher|Windows\.Storage)\b'
  '\busing\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*(global::)?(System\.IO\.(File|Directory|FileInfo|DirectoryInfo)|System\.Diagnostics\.Process|Microsoft\.VisualBasic|Windows\.System\.Launcher|Windows\.Storage)\b'
)

BOUND=(
  'Ambysto.Gate.Core/Store/StoreFile.cs|\bMoveFileEx[A-Za-z]*\b|\bFile\.Move\b|\bFile\.Replace\b'
  'Ambysto.Gate.Core/Filter/UserModeConnectionMonitor.cs|\bGetExtendedTcpTable\b|\bGetExtendedUdpTable\b'
  'Ambysto.Gate.Core/Filter/,Ambysto.Gate.Core/Prompt/,Ambysto.Gate.Core/Simulation/,Ambysto.Gate.App/|\bDisplayNameCache\b|\bIReverseResolver\b|\bDnsReverseResolver\b'
  'Ambysto.Gate.Core/Licensing/LoginItem.cs|\.(SetValue|CreateSubKey|DeleteValue|DeleteSubKey[A-Za-z]*|SetAccessControl)\s*\(|OpenSubKey\([^)]*(writable:\s*true|,\s*true\s*\))|\bRegistry\.SetValue\b|\bReg(Set|Create|Delete|Save|Restore|Replace|Load|Unload|Rename|Copy)[A-Za-z]*\b|\bRegistryKeyPermissionCheck\.ReadWrite'
  'Ambysto.Gate.App/SystemLauncher.cs|\bLauncher\b|\bLaunch(Uri|Folder|File)[A-Za-z]*\b|\bProcess\.Start\b|\bProcessStartInfo\b|\.StartInfo\b|\bnew\s+Process\s*[({]'
  'Ambysto.Gate.App/GlobalHotKeyController.cs|\bRegisterHotKey\b|\bUnregisterHotKey\b'
)

hits=0
report() { echo "$1"; hits=$((hits + $(echo "$1" | wc -l))); }
uncommented() { grep -vE '^[^:]+:[0-9]+:\s*(//|<!--)'; }
for p in "${FORBIDDEN[@]}"; do
  if out=$(grep -rnE "${INCLUDES[@]}" "$p" "$SRC" | uncommented); then report "$out"; fi
done
for rule in "${BOUND[@]}"; do
  place="${rule%%|*}"; p="${rule#*|}"
  if out=$(grep -rnE "${INCLUDES[@]}" "$p" "$SRC" | uncommented | while IFS= read -r line; do
             rel="${line#"$SRC"/}"; file="${rel%%:*}"
             matched_place=0
             IFS=',' read -ra places <<< "$place"
             for pl in "${places[@]}"; do
               if [[ "$pl" == */ ]]; then [[ "$file" == "$pl"* ]] && { matched_place=1; break; }; else [[ "$file" == "$pl" ]] && { matched_place=1; break; }; fi
             done
             [[ "$matched_place" -eq 1 ]] && continue
             echo "$line"
           done | grep .); then
    report "$out"
  fi
done
if [ "$hits" -gt 0 ]; then echo "FAIL: $hits forbidden or misplaced use(s) in $SRC"; exit 1; fi
echo "PASS: no forbidden or misplaced use in $SRC"
