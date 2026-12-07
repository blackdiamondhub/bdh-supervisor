# Read-only snapshot of one or more hub hosts (see README.md). Nothing here holds a host or a secret:
#   BDH_VERIFY_SITES   "key=ssh-destination=hub-lan-ip[=jump-host]" entries, separated by ";"
#                      e.g. "mi=hub-a=10.0.0.10;sp=user@10.0.1.10=10.0.1.10=jump-host"
#   BDH_VERIFY_SUDO    the NAME of the secret holding the hosts' sudo password
#   BDH_SECRETS_CMD    optional: a script that prints a secret given its name
#                      (default: the secrets skill's sec.ps1, called as "<cmd> get <name>")
#   -OutDir            where the JSON goes (default: .\evidence)
#
#   .\m4_verify.ps1 -Label before
#   .\m4_verify.ps1 -Label after -Compare before     (also prints the before/after diff)
param([Parameter(Mandatory)][string]$Label, [string]$Compare = "", [string]$OutDir = (Join-Path $PWD "evidence"))
$ErrorActionPreference = "Stop"
if (-not $env:BDH_VERIFY_SITES) { throw "set BDH_VERIFY_SITES (see README.md)" }
if (-not $env:BDH_VERIFY_SUDO) { throw "set BDH_VERIFY_SUDO to the secret's name (see README.md)" }
$secrets = if ($env:BDH_SECRETS_CMD) { $env:BDH_SECRETS_CMD } else { Join-Path $HOME ".copilot\skills\secrets\sec.ps1" }
if (-not (Test-Path $secrets)) { throw "no secrets command at $secrets (set BDH_SECRETS_CMD)" }
$pw = & $secrets get $env:BDH_VERIFY_SUDO
New-Item -ItemType Directory -Force $OutDir | Out-Null
$hostScript = Join-Path $PSScriptRoot "m4_verify_host.py"
foreach ($entry in $env:BDH_VERIFY_SITES.Split(";", [StringSplitOptions]::RemoveEmptyEntries)) {
    $key, $dest, $ip, $jumpHost = $entry.Split("=")
    $jump = if ($jumpHost) { @("-o", "ProxyJump=$jumpHost") } else { @() }
    & scp -q @jump $hostScript "${dest}:/tmp/m4_verify_host.py"
    $out = $pw | & ssh @jump $dest "sudo -S -p '' python3 /tmp/m4_verify_host.py $ip $Label-$key; rm -f /tmp/m4_verify_host.py" 2>$null
    $file = Join-Path $OutDir "m4-$Label-$key.json"
    [IO.File]::WriteAllText($file, ($out -join "`n"))
    $doc = ($out -join "`n") | ConvertFrom-Json
    "== $key $($doc.taken_utc) -> $file"
    $doc.summary | ConvertTo-Json -Depth 5
    if ($Compare) {
        $old = (Get-Content (Join-Path $OutDir "m4-$Compare-$key.json") -Raw | ConvertFrom-Json).summary
        $a = @{}; $old.app_containers.PSObject.Properties | ForEach-Object { $a[$_.Name] = $_.Value }
        $b = @{}; $doc.summary.app_containers.PSObject.Properties | ForEach-Object { $b[$_.Name] = $_.Value }
        $changed = @($a.Keys + $b.Keys | Sort-Object -Unique | Where-Object { $a[$_] -ne $b[$_] } |
                     ForEach-Object { "$_ $($a[$_]) -> $($b[$_])" })
        "app containers changed: $($changed.Count)"; $changed
        "gateway ids: $($old.gateway_ids -join ',') -> $($doc.summary.gateway_ids -join ',')"
    }
}
