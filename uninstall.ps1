# dcg PowerShell uninstaller
#
# Run from a reviewed local checkout whose provenance you trust:
#   & .\uninstall.ps1
# Releases do not currently publish signed uninstaller assets.
#
# Options:
#   -Dest DIR       Binary install directory (default: ~/.local/bin)
#   -Yes            Skip confirmation prompt
#   -KeepConfig     Preserve config in native and legacy dcg state roots
#   -KeepHistory    Preserve history.db, backups, and local history data
#   -KeepPath       Preserve PATH entry for -Dest
#   -Purge          Remove config and history even if keep flags are set
#   -Quiet          Suppress non-error output
#

Param(
  [string]$Dest = "$HOME\.local\bin",
  [switch]$Yes,
  [switch]$KeepConfig,
  [switch]$KeepHistory,
  [switch]$KeepPath,
  [switch]$Purge,
  [switch]$Quiet,
  # Testing hook: dot-source (`. ./uninstall.ps1 -LoadFunctionsOnly`) to load the
  # functions WITHOUT running the uninstall body (see tests/installer/*.ps1).
  [switch]$LoadFunctionsOnly
)

$ErrorActionPreference = "Stop"

function Write-Info { param($msg) if (-not $Quiet) { Write-Host "[*] $msg" -ForegroundColor Cyan } }
function Write-Ok { param($msg) if (-not $Quiet) { Write-Host "[+] $msg" -ForegroundColor Green } }
function Write-Warn { param($msg) if (-not $Quiet) { Write-Host "[!] $msg" -ForegroundColor Yellow } }
function Write-Err { param($msg) Write-Host "[-] $msg" -ForegroundColor Red }

# Keep this resolver aligned with install.ps1. Only Claude Code honors this
# override; the locations of Grok and other compatible integrations stay fixed.
function Get-ClaudeConfigDir {
  param([string]$HomeDir = $HOME)

  $configDir = $env:CLAUDE_CONFIG_DIR
  if ([string]::IsNullOrEmpty($configDir)) {
    $configDir = Join-Path $HomeDir '.claude'
  } elseif ($configDir -eq '~') {
    $configDir = $HomeDir
  } elseif ($configDir.StartsWith('~/') -or $configDir.StartsWith('~\')) {
    $configDir = Join-Path $HomeDir $configDir.Substring(2)
  }
  if (-not (Split-Path -Path $configDir -IsAbsolute)) {
    $configDir = Join-Path (Get-Location).ProviderPath $configDir
  }
  $configDir
}

function Unconfigure-ClaudeHook {
  param([string]$HomeDir = $HOME)

  $settingsFile = Join-Path (Get-ClaudeConfigDir -HomeDir $HomeDir) 'settings.json'
  Remove-DcgHooksFromJsonFile -Path $settingsFile
}

function Test-CommandTokenLooksLikePath {
  param([string]$Token)

  if ([string]::IsNullOrEmpty($Token)) { return $false }
  ($Token -match '^[A-Za-z]:[\\/]' -or
    $Token.StartsWith('\') -or
    $Token.StartsWith('/') -or
    $Token -match '[\\/]')
}

function Get-QuotedCommandProgram {
  param([string]$Text)

  if ([string]::IsNullOrEmpty($Text) -or $Text.Length -lt 2) { return "" }
  $quote = $Text[0]
  if ($quote -ne "'" -and $quote -ne '"') { return "" }

  $program = New-Object System.Text.StringBuilder
  $index = 1
  while ($index -lt $Text.Length) {
    $character = $Text[$index]
    if ($character -eq $quote) {
      if ($quote -eq "'" -and
          $index + 1 -lt $Text.Length -and
          $Text[$index + 1] -eq "'") {
        [void]$program.Append("'")
        $index += 2
        continue
      }
      return $program.ToString()
    }
    if ($quote -eq '"' -and
        $character -eq [char]96 -and
        $index + 1 -lt $Text.Length) {
      [void]$program.Append($Text[$index + 1])
      $index += 2
      continue
    }
    [void]$program.Append($character)
    $index += 1
  }
  ""
}

function Get-DcgCommandName {
  param([string]$Command)

  if ([string]::IsNullOrWhiteSpace($Command)) { return "" }

  $trimmed = $Command.Trim()
  if ($trimmed.StartsWith('&')) {
    $trimmed = $trimmed.Substring(1).TrimStart()
  }
  if ($trimmed.StartsWith('"') -or $trimmed.StartsWith("'")) {
    $program = Get-QuotedCommandProgram $trimmed
    if ([string]::IsNullOrEmpty($program)) { return "" }
  } else {
    # A BARE (unquoted) value may be a path that itself contains spaces (e.g. an
    # install under `C:\Users\John Doe\.local\bin\dcg.exe`). Splitting on
    # whitespace and keeping token 0 would yield `C:\Users\John` -> wrong basename.
    # Mirror install.ps1: if token 0 looks like a path, take the trailing
    # `/\`-segment's first token as the program, UNLESS some other executable
    # (`*.exe/.cmd/.bat/.ps1 `) appears before it (then dcg is just an argument).
    $program = ($trimmed -split '\s+', 2)[0]
    if (Test-CommandTokenLooksLikePath $program) {
      $normalizedTrimmed = $trimmed -replace '\\', '/'
      $leafFromFullPath = ($normalizedTrimmed -split '/')[-1]
      $leafCommand = (($leafFromFullPath -split '\s+', 2)[0]).Trim('"').Trim("'")
      $prefixBeforeLeaf = $normalizedTrimmed.Substring(0, $normalizedTrimmed.Length - $leafFromFullPath.Length)
      if ((($leafCommand -eq "dcg") -or ($leafCommand -eq "dcg.exe")) -and
          ($prefixBeforeLeaf -notmatch '(?i)\.(?:exe|cmd|bat|ps1)\s')) {
        $program = $leafCommand
      }
    }
  }

  (($program -replace '\\', '/') -split '/')[-1].ToLowerInvariant()
}

function Test-DcgHookCommand {
  param([object]$Hook)

  if ($null -eq $Hook) { return $false }
  if ($Hook -is [System.Collections.IDictionary]) {
    if (-not $Hook.Contains("command")) { return $false }
    $command = $Hook["command"]
  } else {
    $prop = $Hook.PSObject.Properties["command"]
    if ($null -eq $prop) { return $false }
    $command = $prop.Value
  }

  $name = Get-DcgCommandName ([string]$command)
  $name -eq "dcg" -or $name -eq "dcg.exe"
}

function Get-ObjectPropertyValue {
  param([object]$Object, [string]$Name)

  if ($null -eq $Object) { return $null }
  $prop = $Object.PSObject.Properties[$Name]
  if ($null -eq $prop) { return $null }
  # PowerShell unwraps single-element arrays when they leave a function via the
  # output stream, which silently turns a one-entry JSON array into a scalar
  # PSCustomObject. Callers downstream then fail Test-JsonArray, and the
  # uninstaller bails out without stripping the dcg hook from a hooks.json
  # that has only one Bash matcher / one inner hook. Preserve array-ness with
  # the unary comma operator.
  if ($prop.Value -is [array]) { return ,$prop.Value }
  $prop.Value
}

function Test-ObjectPropertyExists {
  param([object]$Object, [string]$Name)

  $null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]
}

function Set-ObjectPropertyValue {
  param([object]$Object, [string]$Name, [object]$Value)

  if ($null -eq $Object.PSObject.Properties[$Name]) {
    $Object | Add-Member -NotePropertyName $Name -NotePropertyValue $Value
  } else {
    $Object.$Name = $Value
  }
}

function Remove-ObjectPropertyValue {
  param([object]$Object, [string]$Name)

  if ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]) {
    $Object.PSObject.Properties.Remove($Name)
  }
}

function Get-JsonArray {
  param([object]$Value)

  if ($null -eq $Value) { return @() }
  if ($Value -is [array]) { return @($Value) }
  @($Value)
}

function Test-JsonArray {
  param([object]$Value)

  $Value -is [array]
}

function Test-EmptyObject {
  param([object]$Object)

  $null -eq $Object -or @($Object.PSObject.Properties).Count -eq 0
}

function Remove-DcgHooksFromGroup {
  # Strip dcg's hook from every matcher entry under a Claude-Code-style event.
  # Looking across all matchers repairs historical misinstallations where dcg
  # was executable but attached to a matcher the agent never invoked. Removes
  # ONLY dcg-owned inner hooks, preserves coexisting hooks/matchers, prunes
  # emptied containers. Return null on malformed matchers so the caller
  # discards all in-memory edits and leaves the original file intact.
  param(
    [object]$Config,
    [string]$GroupName,
    [string]$EventName
  )

  $hooks = Get-ObjectPropertyValue $config $GroupName
  if ($null -eq $hooks -or $hooks -isnot [psobject]) { return $false }

  if (-not (Test-ObjectPropertyExists $hooks $EventName)) { return $false }
  $preToolUse = Get-ObjectPropertyValue $hooks $EventName
  if (-not (Test-JsonArray $preToolUse)) { return $null }

  $newPreToolUse = @()
  $removed = $false

  foreach ($entry in (Get-JsonArray $preToolUse)) {
    $inner = Get-ObjectPropertyValue $entry "hooks"
    if ($null -eq $inner) {
      $newPreToolUse += $entry
      continue
    }
    if (-not (Test-JsonArray $inner)) {
      return $null
    }

    $entryRemoved = $false
    $filtered = @()
    foreach ($hook in (Get-JsonArray $inner)) {
      if (Test-DcgHookCommand $hook) {
        $removed = $true
        $entryRemoved = $true
      } else {
        $filtered += $hook
      }
    }

    if ($entryRemoved) {
      # Drop the group only when removing dcg's hooks EMPTIED it. A matcher
      # group the user wrote with an originally-empty "hooks": [] — or one
      # that keeps non-dcg hooks — survives untouched (matches uninstall.sh:
      # bash prunes only `inner and not filtered` groups).
      if ($filtered.Count -eq 0) { continue }
      Set-ObjectPropertyValue $entry "hooks" $filtered
    }
    $newPreToolUse += $entry
  }

  if (-not $removed) { return $false }

  if ($newPreToolUse.Count -gt 0) {
    Set-ObjectPropertyValue $hooks $EventName $newPreToolUse
  } else {
    Remove-ObjectPropertyValue $hooks $EventName
  }

  if (Test-EmptyObject $hooks) {
    Remove-ObjectPropertyValue $config $GroupName
  }
  $true
}

function Remove-DcgHooksFromJsonFile {
  param(
    [string]$Path,
    [switch]$DeleteEmptyFile,
    [string]$EventName = "PreToolUse"
  )

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  try {
    $config = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
  } catch {
    Write-Warn "Could not parse $Path; leaving it unchanged"
    return $false
  }
  if ($null -eq $config -or $config -isnot [psobject]) { return $false }

  $removed = Remove-DcgHooksFromGroup -Config $config -GroupName 'hooks' -EventName $EventName
  if (-not $removed) { return $false }

  if ((Test-EmptyObject $config) -and $DeleteEmptyFile) {
    Remove-Item -Force -LiteralPath $Path
  } else {
    # Write UTF-8 without BOM: Codex's JSON parser rejects the BOM byte sequence
    # at offset 0 ("expected value at line 1 column 1"), and `Set-Content -Encoding UTF8`
    # on Windows PowerShell 5.1 writes a BOM. Use the .NET API directly because
    # `-Encoding UTF8NoBOM` is PowerShell 6+ only. Mirrors the install.ps1 fix. (#125)
    [System.IO.File]::WriteAllText(
      $Path,
      ($config | ConvertTo-Json -Depth 20),
      (New-Object System.Text.UTF8Encoding $false)
    )
  }

  $true
}

function Remove-DcgStateDirectories {
  # Releases before 0.15 wrote history.db beside config.toml in $ConfigDir.
  # Treat it and SQLite's live sidecars as history so -KeepConfig and
  # -KeepHistory remain independent. Backups also share the native Windows
  # config root because dirs::data_dir() resolves to roaming AppData. $DataDir
  # (%LOCALAPPDATA%\dcg) holds local logs and, since 0.15, the default
  # history.db (#381); it is removed as a whole unless -KeepHistory.
  param(
    [string]$ConfigDir,
    [string]$DataDir,
    [switch]$KeepConfig,
    [switch]$KeepHistory
  )

  $historyNames = @(
    "history.db",
    "history.db-wal",
    "history.db-shm",
    "backups",
    "blocked.log"
  )
  $sameStateRoot = (
    [System.IO.Path]::GetFullPath($ConfigDir) -ieq
    [System.IO.Path]::GetFullPath($DataDir)
  )

  if (Test-Path $ConfigDir -PathType Container) {
    if (-not $KeepConfig -and -not $KeepHistory) {
      Remove-Item -Recurse -Force -LiteralPath $ConfigDir
      Write-Ok "Removed $ConfigDir"
    } elseif (-not $KeepConfig) {
      foreach ($item in @(Get-ChildItem -Force -LiteralPath $ConfigDir)) {
        if ($item.Name -notin $historyNames) {
          Remove-Item -Recurse -Force -LiteralPath $item.FullName
        }
      }
      Write-Ok "Removed configuration from $ConfigDir (preserved history)"
    } elseif (-not $KeepHistory) {
      foreach ($name in $historyNames) {
        $historyPath = Join-Path $ConfigDir $name
        if (Test-Path -LiteralPath $historyPath) {
          Remove-Item -Recurse -Force -LiteralPath $historyPath
        }
      }
      Write-Ok "Removed history database from $ConfigDir"
    }
  }

  if (-not $sameStateRoot -and -not $KeepHistory -and
      (Test-Path $DataDir -PathType Container)) {
    Remove-Item -Recurse -Force -LiteralPath $DataDir
    Write-Ok "Removed $DataDir"
  }
}

function Remove-DcgFromUserPath {
  param([string]$PathToRemove)

  $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
  if ([string]::IsNullOrWhiteSpace($userPath)) { return $false }

  $target = $PathToRemove.TrimEnd([char[]]@('\', '/'))
  $parts = @()
  $removed = $false

  foreach ($part in ($userPath -split ';')) {
    if ([string]::IsNullOrWhiteSpace($part)) { continue }
    if ($part.TrimEnd([char[]]@('\', '/')) -ieq $target) {
      $removed = $true
      continue
    }
    $parts += $part
  }

  if ($removed) {
    [Environment]::SetEnvironmentVariable("PATH", ($parts -join ';'), "User")
  }

  $removed
}

function Unconfigure-CursorHook {
  # Remove dcg from ~/.cursor/hooks.json (beforeShellExecution[]) and delete our
  # marker-guarded bridge script. Preserves coexisting hooks. Returns $true if any
  # dcg artifact was removed.
  param([string]$HomeDir = $HOME)
  $removed = $false
  $cursorDir = Join-Path $HomeDir ".cursor"
  $bridge = Join-Path (Join-Path $cursorDir "hooks") "dcg-pre-shell.ps1"
  if ((Test-Path $bridge -PathType Leaf) -and
      ((Get-Content -Raw -LiteralPath $bridge) -match 'dcg-cursor-hook')) {
    Remove-Item -Force -LiteralPath $bridge -ErrorAction SilentlyContinue
    $removed = $true
  }
  $hooksFile = Join-Path $cursorDir "hooks.json"
  if (-not (Test-Path $hooksFile -PathType Leaf)) { return $removed }
  try { $config = Get-Content -Raw -LiteralPath $hooksFile | ConvertFrom-Json }
  catch { Write-Warn "Could not parse $hooksFile; leaving it unchanged"; return $removed }
  if ($null -eq $config -or $config -isnot [psobject]) { return $removed }
  $hooks = Get-ObjectPropertyValue $config "hooks"
  if ($null -eq $hooks -or $hooks -isnot [psobject]) { return $removed }
  if (-not (Test-ObjectPropertyExists $hooks "beforeShellExecution")) { return $removed }
  $entries = Get-JsonArray (Get-ObjectPropertyValue $hooks "beforeShellExecution")
  $kept = @()
  foreach ($e in $entries) {
    $cmd = [string](Get-ObjectPropertyValue $e "command")
    if (($cmd -match 'dcg-pre-shell') -or ((Get-DcgCommandName $cmd) -in @('dcg', 'dcg.exe'))) {
      $removed = $true; continue
    }
    $kept += $e
  }
  if (-not $removed) { return $false }
  if ($kept.Count -gt 0) { Set-ObjectPropertyValue $hooks "beforeShellExecution" $kept }
  else { Remove-ObjectPropertyValue $hooks "beforeShellExecution" }
  if (Test-EmptyObject $hooks) { Remove-ObjectPropertyValue $config "hooks" }
  $remainingKeys = @($config.PSObject.Properties.Name | Where-Object { $_ -ne 'version' })
  if ($remainingKeys.Count -eq 0) {
    Remove-Item -Force -LiteralPath $hooksFile  # dcg-created file; nothing left but version
  } else {
    [System.IO.File]::WriteAllText($hooksFile, ($config | ConvertTo-Json -Depth 20),
      (New-Object System.Text.UTF8Encoding $false))
  }
  $true
}

function Unconfigure-CopilotHook {
  # Remove dcg from the user-level hook by default. -RepoRoot selects the
  # legacy repo-local path written by dcg <= 0.6.5 so uninstall can clean both.
  # strip the dcg bash/powershell fields, drop an entry only if it has no other
  # platform field, preserve coexisting hooks. Returns $true if removed.
  param([string]$CopilotHome, [string]$RepoRoot)
  if (-not [string]::IsNullOrEmpty($RepoRoot)) {
    $hookFile = Join-Path (Join-Path (Join-Path $RepoRoot ".github") "hooks") "dcg.json"
  } else {
    if ([string]::IsNullOrEmpty($CopilotHome)) {
      if (-not [string]::IsNullOrWhiteSpace($env:COPILOT_HOME)) {
        $CopilotHome = $env:COPILOT_HOME
      } else {
        $CopilotHome = Join-Path $HOME ".copilot"
      }
    }
    $hookFile = Join-Path (Join-Path $CopilotHome "hooks") "dcg.json"
  }
  if (-not (Test-Path $hookFile -PathType Leaf)) { return $false }
  try { $config = Get-Content -Raw -LiteralPath $hookFile | ConvertFrom-Json } catch { return $false }
  if ($null -eq $config -or $config -isnot [psobject]) { return $false }
  $hooks = Get-ObjectPropertyValue $config "hooks"
  if ($null -eq $hooks -or $hooks -isnot [psobject]) { return $false }
  # Match the event key explicitly and case-insensitively: Copilot's schema is
  # camelCase `preToolUse`, but historical dcg releases could leave a
  # PascalCase `PreToolUse` entry behind; clean every matching spelling (#253).
  $preProps = @($hooks.PSObject.Properties | Where-Object { $_.Name.ToLowerInvariant() -eq 'pretooluse' })
  if ($preProps.Count -eq 0) { return $false }
  $removed = $false
  foreach ($prop in $preProps) {
    $preKey = $prop.Name
    $entries = Get-JsonArray $prop.Value
    $kept = @()
    $keyRemoved = $false
    foreach ($e in $entries) {
      if ($e -isnot [psobject]) { $kept += $e; continue }
      foreach ($field in @("bash", "powershell")) {
        $val = Get-ObjectPropertyValue $e $field
        if ($null -ne $val -and ((Get-DcgCommandName ([string]$val)) -in @('dcg', 'dcg.exe'))) {
          Remove-ObjectPropertyValue $e $field
          $keyRemoved = $true
        }
      }
      $hasPlatform = (Test-ObjectPropertyExists $e "bash") -or (Test-ObjectPropertyExists $e "powershell")
      if ($hasPlatform) { $kept += $e }  # else: drop the now-empty dcg entry
    }
    if (-not $keyRemoved) { continue }
    $removed = $true
    if ($kept.Count -gt 0) { Set-ObjectPropertyValue $hooks $preKey $kept }
    else { Remove-ObjectPropertyValue $hooks $preKey }
  }
  if (-not $removed) { return $false }
  if (Test-EmptyObject $hooks) { Remove-ObjectPropertyValue $config "hooks" }
  $remainingKeys = @($config.PSObject.Properties.Name | Where-Object { $_ -ne 'version' })
  if ($remainingKeys.Count -eq 0) {
    Remove-Item -Force -LiteralPath $hookFile
  } else {
    [System.IO.File]::WriteAllText($hookFile, ($config | ConvertTo-Json -Depth 20),
      (New-Object System.Text.UTF8Encoding $false))
  }
  $true
}

function Get-HermesConfigDir {
  # The directory whose config.yaml Hermes Agent actually reads (mirror of the
  # resolver in install.ps1): HERMES_HOME when set, else %LOCALAPPDATA%\hermes
  # on native Windows, else ~/.hermes (Linux/macOS pwsh).
  param([string]$HomeDir = $HOME)
  if (-not [string]::IsNullOrWhiteSpace($env:HERMES_HOME)) { return $env:HERMES_HOME }
  if ($env:OS -eq 'Windows_NT') {
    $base = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($base)) {
      try {
        $base = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
      } catch { $base = $null }
    }
    if (-not [string]::IsNullOrWhiteSpace($base)) { return (Join-Path $base 'hermes') }
  }
  Join-Path $HomeDir '.hermes'
}

function Unconfigure-HermesHook {
  # Remove dcg from Hermes' config.yaml. Native Windows Hermes reads
  # HERMES_HOME (default %LOCALAPPDATA%\hermes); pre-#270 dcg installers wrote
  # to ~/.hermes — so clean BOTH locations. With powershell-yaml: strip the dcg
  # pre_tool_call entry (leave hooks_auto_accept, which other hooks may rely on).
  # Without the module: never edit arbitrary YAML — warn the user to remove it.
  # Returns $true if any dcg entry was removed.
  param([string]$HomeDir = $HOME)
  $dirs = @((Get-HermesConfigDir -HomeDir $HomeDir), (Join-Path $HomeDir ".hermes")) |
    Select-Object -Unique
  $removedAny = $false
  foreach ($dir in $dirs) {
    $cfg = Join-Path $dir "config.yaml"
    if (-not (Test-Path $cfg -PathType Leaf)) { continue }
    if ($null -eq (Get-Module -ListAvailable -Name powershell-yaml -ErrorAction SilentlyContinue)) {
      Write-Warn "powershell-yaml not installed; remove the dcg entry from $cfg manually."
      continue
    }
    Import-Module powershell-yaml -ErrorAction SilentlyContinue
    try { $doc = (Get-Content -Raw -LiteralPath $cfg | ConvertFrom-Yaml) } catch { continue }
    if ($doc -isnot [System.Collections.IDictionary]) { continue }
    $hooks = $doc["hooks"]
    if ($hooks -isnot [System.Collections.IDictionary]) { continue }
    $list = $hooks["pre_tool_call"]
    if ($null -eq $list) { continue }
    $kept = @(@($list) | Where-Object {
        -not (($_ -is [System.Collections.IDictionary]) -and
              ((Get-DcgCommandName ([string]$_["command"])) -in @('dcg', 'dcg.exe')))
      })
    if ($kept.Count -eq @($list).Count) { continue }
    if ($kept.Count -gt 0) { $hooks["pre_tool_call"] = $kept } else { $hooks.Remove("pre_tool_call") }
    [System.IO.File]::WriteAllText($cfg, (ConvertTo-Yaml $doc), (New-Object System.Text.UTF8Encoding $false))
    $removedAny = $true
  }
  $removedAny
}

function Get-CrushConfigPath {
  # Crush's user config, resolved the way Crush does (#388): the
  # CRUSH_GLOBAL_CONFIG directory override, else $XDG_CONFIG_HOME/crush, else
  # ~/.config/crush — on Windows too.
  param([string]$HomeDir = $HOME)
  $dir = if (-not [string]::IsNullOrWhiteSpace($env:CRUSH_GLOBAL_CONFIG)) {
    $env:CRUSH_GLOBAL_CONFIG
  } elseif (-not [string]::IsNullOrWhiteSpace($env:XDG_CONFIG_HOME)) {
    Join-Path $env:XDG_CONFIG_HOME 'crush'
  } else {
    Join-Path (Join-Path $HomeDir '.config') 'crush'
  }
  Join-Path $dir 'crush.json'
}

function Test-CrushPreToolUseKey {
  # Crush folds case- and separator-insensitive spellings onto "PreToolUse".
  param([string]$Key)
  (($Key -replace '[-_]', '').ToLowerInvariant()) -eq 'pretooluse'
}

function Remove-DcgHooksFromCrushConfig {
  # Crush hook entries are FLAT `{name, matcher, command, timeout}` objects
  # (no inner `hooks` array). Drop only entries whose command is dcg, under
  # every spelling of the PreToolUse key; keep everything else verbatim.
  param([string]$Path)

  if (-not (Test-Path $Path -PathType Leaf)) { return $false }

  try {
    $config = Get-Content -Raw -Path $Path | ConvertFrom-Json
  } catch {
    Write-Warn "Could not parse $Path; leaving it unchanged"
    return $false
  }
  if ($null -eq $config -or $config -isnot [psobject]) { return $false }

  $hooks = Get-ObjectPropertyValue $config "hooks"
  if ($null -eq $hooks -or $hooks -isnot [psobject]) { return $false }

  $removed = $false
  foreach ($prop in @($hooks.PSObject.Properties)) {
    if (-not (Test-CrushPreToolUseKey $prop.Name)) { continue }
    $entries = Get-ObjectPropertyValue $hooks $prop.Name
    if (-not (Test-JsonArray $entries)) { continue }
    $kept = @()
    foreach ($entry in (Get-JsonArray $entries)) {
      if (Test-DcgHookCommand $entry) { $removed = $true } else { $kept += $entry }
    }
    if ($kept.Count -ne (Get-JsonArray $entries).Count) {
      Set-ObjectPropertyValue $hooks $prop.Name $kept
    }
  }

  if (-not $removed) { return $false }

  [System.IO.File]::WriteAllText(
    $Path,
    ($config | ConvertTo-Json -Depth 20),
    (New-Object System.Text.UTF8Encoding $false)
  )
  $true
}

function Unconfigure-CrushHook {
  # User-level crush.json plus any repo-local crush.json / .crush.json written
  # by `dcg install --crush --project`.
  param([string]$HomeDir = $HOME, [string]$RepoRoot = '')
  $paths = @((Get-CrushConfigPath -HomeDir $HomeDir))
  if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
    $paths += (Join-Path $RepoRoot 'crush.json')
    $paths += (Join-Path $RepoRoot '.crush.json')
  }
  $removed = $false
  foreach ($path in $paths) {
    if (Remove-DcgHooksFromCrushConfig -Path $path) { $removed = $true }
  }
  $removed
}

function Get-ReasonixHomeOverride {
  # REASONIX_HOME as Reasonix reads it (#358): trimmed, with a leading `~`
  # expanded; $null when unset or blank.
  param([string]$HomeDir = $HOME)
  if ([string]::IsNullOrWhiteSpace($env:REASONIX_HOME)) { return $null }
  $dir = $env:REASONIX_HOME.Trim()
  if ($dir -eq '~') { return $HomeDir }
  if ($dir.StartsWith('~/') -or $dir.StartsWith('~\')) { return (Join-Path $HomeDir $dir.Substring(2)) }
  $dir
}

function Get-ReasonixSettingsPaths {
  # Every user-level settings file a dcg Reasonix hook can live in (#358):
  # REASONIX_HOME, %APPDATA%\reasonix (or %USERPROFILE%\AppData\Roaming\reasonix),
  # and the legacy ~\.reasonix that Reasonix still reads while the primary file
  # is missing. All are cleaned: an install made under different settings may
  # have written any of them, and only dcg's own entries are removed.
  param([string]$HomeDir = $HOME)
  $base = if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
    $env:APPDATA
  } else {
    Join-Path (Join-Path $HomeDir 'AppData') 'Roaming'
  }
  $homes = @(
    (Get-ReasonixHomeOverride -HomeDir $HomeDir),
    (Join-Path $base 'reasonix'),
    (Join-Path $HomeDir '.reasonix')
  ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
  @($homes | ForEach-Object { Join-Path $_ 'settings.json' } | Select-Object -Unique)
}

function Unconfigure-ReasonixHook {
  # User-level settings plus any repo-local .reasonix\settings.json written by
  # `dcg install --reasonix --project`. The entries are `hooks.PreToolUse[]`
  # objects with a `command`, the shape the Crush editor already handles.
  param([string]$HomeDir = $HOME, [string]$RepoRoot = '')
  $paths = @(Get-ReasonixSettingsPaths -HomeDir $HomeDir)
  if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
    $paths += (Join-Path (Join-Path $RepoRoot '.reasonix') 'settings.json')
  }
  $removed = $false
  foreach ($path in $paths) {
    if (Remove-DcgHooksFromCrushConfig -Path $path) { $removed = $true }
  }
  $removed
}

function Test-DroidDcgRegistration {
  # Conservative inventory only. Unreadable or unexpected file kinds require
  # native inspection before we can safely remove the DCG executable.
  param([string]$FactoryDir)
  foreach ($relative in @('hooks.json', 'settings.json', 'settings.local.json', 'hooks/hooks.json')) {
    $candidate = Join-Path $FactoryDir $relative
    if (-not (Test-Path -LiteralPath $candidate)) { continue }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $true }
    try {
      # An escaped JSON executable name still invokes DCG. The native parser
      # decides ownership; Unicode escapes are a conservative inventory hit.
      if ((Get-Content -LiteralPath $candidate -Raw -ErrorAction Stop) -match '(?i)dcg|\\u[0-9a-f]{4}') { return $true }
    } catch {
      return $true
    }
  }
  $false
}

function Unconfigure-DroidHook {
  # Use the same native editor as manual uninstall, before deleting dcg.exe.
  # This handles both Factory JSON shapes and removes only DCG-owned hooks.
  param([string]$Binary, [string]$HomeDir = $HOME, [string]$RepoRoot = '')
  $userConfigured = Test-DroidDcgRegistration -FactoryDir (Join-Path $HomeDir '.factory')
  $projectConfigured = (-not [string]::IsNullOrWhiteSpace($RepoRoot)) -and
    (Test-DroidDcgRegistration -FactoryDir (Join-Path $RepoRoot '.factory'))
  if (-not $userConfigured -and -not $projectConfigured) { return $true }
  if ([string]::IsNullOrWhiteSpace($Binary) -or -not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    Write-Warn "Factory Droid cleanup requires DCG with Droid support. Run 'dcg uninstall --droid' and --project in each configured project."
    return $false
  }
  try {
    $Binary = [System.IO.Path]::GetFullPath($Binary)
    if ($userConfigured) {
      & $Binary uninstall --droid | Out-Host
      if ($LASTEXITCODE -ne 0) {
        Write-Warn "Factory Droid user hook cleanup failed; inspect ~/.factory before removing DCG."
        return $false
      }
    }
    if ($projectConfigured) {
      Push-Location -LiteralPath $RepoRoot
      try {
        & $Binary uninstall --droid --project | Out-Host
        if ($LASTEXITCODE -ne 0) {
          Write-Warn "Factory Droid project hook cleanup failed at $RepoRoot/.factory."
          return $false
        }
      } finally {
        Pop-Location
      }
    }
  } catch {
    Write-Warn "Factory Droid hook cleanup failed: $_"
    return $false
  }
  $true
}

function Get-DcgRepositoryRoot {
  param([string]$StartDir = (Get-Location).Path)
  try {
    $current = Get-Item -LiteralPath $StartDir -ErrorAction Stop
    while ($null -ne $current) {
      if (Test-Path -LiteralPath (Join-Path $current.FullName '.git')) { return $current.FullName }
      $current = $current.Parent
    }
    return [System.IO.Path]::GetFullPath($StartDir)
  } catch {
    return $StartDir
  }
}

function Test-AntigravityHookCandidate {
  param([string]$Path)
  try {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    # Let the native reader diagnose broken links or unexpected file kinds.
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($null -ne $item.UnixStat -and $item.UnixStat.ItemType -ne 'File')) { return $true }
    # Inventory only. JSON-escaped executable names also require native inspection.
    return ((Get-Content -Raw -Encoding UTF8 -LiteralPath $Path -ErrorAction Stop) -match '(?i)dcg|\\u[0-9a-f]{4}')
  } catch [System.Management.Automation.ItemNotFoundException] {
    return $false
  } catch {
    return $true
  }
}

function Unconfigure-AntigravityHook {
  param([string]$Binary, [string]$HomeDir = $HOME)
  try {
    $user = Test-AntigravityHookCandidate (Join-Path $HomeDir '.gemini/config/hooks.json')
    $project = $false
    $directory = Get-Item -LiteralPath (Get-Location).ProviderPath -Force -ErrorAction Stop
    $root = Get-DcgRepositoryRoot -StartDir $directory.FullName
    while ($null -ne $directory) {
      foreach ($alias in @('.agents', '.agent', '_agents', '_agent')) {
        if (Test-AntigravityHookCandidate (Join-Path $directory.FullName "$alias/hooks.json")) {
          $project = $true
          break
        }
      }
      if ($project -or $directory.FullName -eq $root) { break }
      $directory = $directory.Parent
    }
    if (-not $user -and -not $project) { return $true }

    # The native editor owns registration matching and preserves coexisting
    # handlers. Keep the original cwd so --project includes every active alias.
    $exe = (Get-Item -LiteralPath $Binary -ErrorAction Stop).FullName
    foreach ($scope in @('user', 'project')) {
      if (($scope -eq 'user' -and -not $user) -or ($scope -eq 'project' -and -not $project)) { continue }
      $arguments = @('uninstall', '--agy')
      if ($scope -eq 'project') { $arguments += '--project' }
      & $exe @arguments | Out-Host
      if ($LASTEXITCODE -ne 0) { throw "dcg $($arguments -join ' ') exited with code $LASTEXITCODE" }
    }
  } catch {
    Write-Warn "Antigravity hook cleanup failed: $_"
    return $false
  }
  $true
}

function Get-OmpConfigRoot {
  param(
    [string]$HomeDir = $HOME,
    [bool]$WindowsSemantics = ([System.IO.Path]::DirectorySeparatorChar -eq '\')
  )
  $configName = if ([string]::IsNullOrEmpty($env:PI_CONFIG_DIR)) { '.omp' } else { $env:PI_CONFIG_DIR }
  $configName = if ($WindowsSemantics) {
    $configName.TrimStart([char[]]@('\', '/'))
  } else {
    $configName.TrimStart([char[]]@('/'))
  }
  if ($WindowsSemantics -and $configName -match '^[A-Za-z]:') {
    throw "PI_CONFIG_DIR must be a directory name relative to HOME on Windows, not drive-qualified path '$($env:PI_CONFIG_DIR)'"
  }
  try {
    $joined = if ($configName.Length -eq 0) { $HomeDir } else { [System.IO.Path]::Combine($HomeDir, $configName) }
    [System.IO.Path]::GetFullPath($joined)
  } catch {
    throw "Could not resolve PI_CONFIG_DIR '$($env:PI_CONFIG_DIR)' beneath HOME '$HomeDir': $($_.Exception.Message)"
  }
}

function Get-OmpAgentDir {
  # Mirror OMP's active-profile directory resolution closely enough for safe,
  # marker-owned extension cleanup.
  param([string]$HomeDir = $HOME)
  $configRoot = Get-OmpConfigRoot -HomeDir $HomeDir

  $profile = $null
  if (Test-Path Env:OMP_PROFILE) { $profile = $env:OMP_PROFILE }
  elseif (Test-Path Env:PI_PROFILE) { $profile = $env:PI_PROFILE }
  if ($null -ne $profile) { $profile = $profile.Trim() }
  $validProfile = (-not [string]::IsNullOrEmpty($profile)) -and
    ($profile -cne 'default') -and ($profile.Length -le 64) -and
    ($profile -cmatch '^[a-z0-9][a-z0-9._-]*$') -and (-not $profile.EndsWith('.')) -and
    ($profile -notmatch '^(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)')
  if ($validProfile) {
    return [System.IO.Path]::Combine($configRoot, 'profiles', $profile, 'agent')
  }
  if (-not [string]::IsNullOrEmpty($env:PI_CODING_AGENT_DIR)) {
    # setProfile() propagates a named profile's derived path through this
    # legacy variable. A higher-priority explicit default can leave that value
    # stale beside PI_PROFILE. Match upstream's provenance check exactly:
    # validate the losing profile, derive its path, then compare ordinally.
    $activeProfileIsDefault = [string]::IsNullOrEmpty($profile) -or ($profile -ceq 'default')
    $legacyProfile = $env:PI_PROFILE
    if ($null -ne $legacyProfile) { $legacyProfile = $legacyProfile.Trim() }
    $validLegacyProfile = $activeProfileIsDefault -and
      (-not [string]::IsNullOrEmpty($legacyProfile)) -and
      ($legacyProfile -cne 'default') -and ($legacyProfile.Length -le 64) -and
      [regex]::IsMatch($legacyProfile, '^[a-z0-9][a-z0-9._-]*$') -and
      (-not $legacyProfile.EndsWith('.')) -and
      (-not [regex]::IsMatch(
        $legacyProfile,
        '^(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
      ))
    if ($validLegacyProfile) {
      $derivedAgentDir = [System.IO.Path]::Combine($configRoot, 'profiles', $legacyProfile, 'agent')
      if ([string]::Equals(
        $env:PI_CODING_AGENT_DIR,
        $derivedAgentDir,
        [System.StringComparison]::Ordinal
      )) {
        return [System.IO.Path]::Combine($configRoot, 'agent')
      }
    }
    return $env:PI_CODING_AGENT_DIR
  }
  [System.IO.Path]::Combine($configRoot, 'agent')
}

function Get-OmpProfileDirectories {
  param([string]$Path)
  # Keep the one-argument overload for Windows PowerShell 5.1 compatibility.
  # Its compatible enumeration does not skip Hidden/System attributes, unlike
  # the default directory-listing cmdlet, so inactive hidden profiles are included.
  [System.IO.Directory]::GetDirectories($Path)
}

function Read-OmpExtensionText {
  param([string]$Path)
  [System.IO.File]::ReadAllText($Path)
}

function Remove-OmpExtensionFile {
  param([string]$Path)
  if ([System.IO.Path]::DirectorySeparatorChar -eq '\') {
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
  } else {
    [System.IO.File]::Delete($Path)
  }
}

function Test-OmpMissingPathException {
  param([System.Exception]$Exception)
  while ($null -ne $Exception.InnerException) { $Exception = $Exception.InnerException }
  ($Exception -is [System.IO.FileNotFoundException]) -or
    ($Exception -is [System.IO.DirectoryNotFoundException])
}

function Unconfigure-OmpExtension {
  # Remove only marker-owned dcg-guard.ts files; preserve user-authored files.
  # Sweep all profiles under the default/current config roots so changing
  # profiles after installation cannot leave a live extension behind.
  param([string]$HomeDir = $HOME, [string]$RepoRoot = '')
  if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    # OMP project extensions are discovered from the process cwd only. Do not
    # walk to a Git ancestor: that can remove an inactive ancestor extension
    # while leaving the extension loaded from the current directory in place.
    $RepoRoot = (Get-Location).Path
  }
  $removed = $false
  $failed = $false
  $configRoots = @([System.IO.Path]::Combine($HomeDir, '.omp'))
  $currentConfigRoot = $null
  try {
    $currentConfigRoot = Get-OmpConfigRoot -HomeDir $HomeDir
    $configRoots += $currentConfigRoot
  } catch {
    $failed = $true
    Write-Warn "Could not resolve the Oh My Pi config root: $($_.Exception.Message)"
  }
  $configRoots = @($configRoots | Select-Object -Unique)
  $paths = @([System.IO.Path]::Combine($RepoRoot, '.omp', 'extensions', 'dcg-guard.ts'))
  if ($null -ne $currentConfigRoot) {
    try {
      $paths += [System.IO.Path]::Combine((Get-OmpAgentDir -HomeDir $HomeDir), 'extensions', 'dcg-guard.ts')
    } catch {
      $failed = $true
      Write-Warn "Could not resolve the active Oh My Pi agent directory: $($_.Exception.Message)"
    }
  }
  if (-not [string]::IsNullOrEmpty($env:PI_CODING_AGENT_DIR)) {
    $paths += [System.IO.Path]::Combine($env:PI_CODING_AGENT_DIR, 'extensions', 'dcg-guard.ts')
  }
  foreach ($configRoot in $configRoots) {
    $paths += [System.IO.Path]::Combine($configRoot, 'agent', 'extensions', 'dcg-guard.ts')
    $profilesRoot = [System.IO.Path]::Combine($configRoot, 'profiles')
    try {
      foreach ($profileDir in Get-OmpProfileDirectories -Path $profilesRoot) {
        $paths += [System.IO.Path]::Combine($profileDir, 'agent', 'extensions', 'dcg-guard.ts')
      }
    } catch {
      if (Test-OmpMissingPathException -Exception $_.Exception) { continue }
      $failed = $true
      Write-Warn "Could not inspect Oh My Pi profiles under ${profilesRoot}: $($_.Exception.Message)"
    }
  }
  $paths = @($paths | Select-Object -Unique)
  foreach ($extension in $paths) {
    try {
      $content = Read-OmpExtensionText -Path $extension
    } catch {
      if (Test-OmpMissingPathException -Exception $_.Exception) { continue }
      $failed = $true
      Write-Warn "Could not inspect Oh My Pi extension at ${extension}: $($_.Exception.Message)"
      continue
    }
    # Marker ownership is an exact, case-sensitive ASCII-spelling contract.
    # PowerShell's regex operators are case-insensitive by default, so use an
    # ordinal substring search to stay aligned with the Rust and Unix paths.
    if ($content.IndexOf('dcg-omp-extension', [System.StringComparison]::Ordinal) -lt 0) { continue }
    try {
      Remove-OmpExtensionFile -Path $extension
      if ([System.IO.File]::Exists($extension)) {
        throw "file still exists after removal"
      }
      $removed = $true
    } catch {
      $failed = $true
      Write-Warn "Could not remove Oh My Pi extension at ${extension}: $($_.Exception.Message)"
    }
  }
  $removed -and (-not $failed)
}

# Testing entrypoint: when dot-sourced with -LoadFunctionsOnly, stop here so the
# functions above are available without running the uninstall body below.
if ($LoadFunctionsOnly) { return }

if ($Purge) {
  $KeepConfig = $false
  $KeepHistory = $false
}

if (-not $Yes) {
  Write-Warn "This will remove dcg hooks and the installed dcg.exe binary."
  $answer = Read-Host "Continue? [y/N]"
  if ($answer -notmatch '^[Yy]$') {
    Write-Info "Cancelled"
    exit 0
  }
}

$binary = Join-Path $Dest "dcg.exe"

$claudeSettings = Join-Path (Get-ClaudeConfigDir) 'settings.json'
if (Unconfigure-ClaudeHook) {
  Write-Ok "Removed Claude Code hook from $claudeSettings"
}

$codexHooks = Join-Path (Join-Path $HOME ".codex") "hooks.json"
if (Remove-DcgHooksFromJsonFile -Path $codexHooks -DeleteEmptyFile) {
  Write-Ok "Removed Codex CLI hook"
}

# Gemini CLI (BeforeTool / run_shell_command).
$geminiSettings = Join-Path (Join-Path $HOME ".gemini") "settings.json"
if (Remove-DcgHooksFromJsonFile -Path $geminiSettings -EventName "BeforeTool" -DeleteEmptyFile) {
  Write-Ok "Removed Gemini CLI hook"
}

# Cursor IDE (hooks.json + PowerShell bridge).
if (Unconfigure-CursorHook) { Write-Ok "Removed Cursor IDE hook + bridge" }

# GitHub Copilot CLI: user-level hook plus the legacy repo-local hook, if the
# uninstaller is running inside a repository that still has one.
if (Unconfigure-CopilotHook) { Write-Ok "Removed user-level GitHub Copilot CLI hook" }
if (Get-Command git -ErrorAction SilentlyContinue) {
  $legacyRepo = (& git rev-parse --show-toplevel 2>$null)
  if (-not [string]::IsNullOrWhiteSpace($legacyRepo) -and
      (Unconfigure-CopilotHook -RepoRoot ($legacyRepo.Trim()))) {
    Write-Ok "Removed legacy repo-local GitHub Copilot CLI hook"
  }
}

# Hermes Agent (HERMES_HOME / %LOCALAPPDATA%\hermes / ~/.hermes config.yaml).
if (Unconfigure-HermesHook) { Write-Ok "Removed Hermes hook" }

# Posit Assistant (~/.posit/assistant/settings.json): Claude-Code-shaped hooks,
# so the generic remover applies. Deliberately NO -DeleteEmptyFile — Posit
# Assistant keeps unrelated settings (model, permissions, ...) in this file.
$positAssistantSettings = Join-Path (Join-Path (Join-Path $HOME ".posit") "assistant") "settings.json"
if (Remove-DcgHooksFromJsonFile -Path $positAssistantSettings) {
  Write-Ok "Removed Posit Assistant hook"
}

# Grok (xAI): ~/.grok/hooks/dcg.json is a dcg-OWNED file — delete it outright
# (user-level and any project-local copy).
foreach ($grokHook in @((Join-Path (Join-Path (Join-Path $HOME ".grok") "hooks") "dcg.json"),
                        (Join-Path (Join-Path (Join-Path (Get-Location) ".grok") "hooks") "dcg.json"))) {
  if (Test-Path $grokHook -PathType Leaf) {
    Remove-Item -Force -LiteralPath $grokHook -ErrorAction SilentlyContinue
    Write-Ok "Removed Grok hook ($grokHook)"
  }
}

if (-not (Unconfigure-AntigravityHook -Binary $binary)) {
  Write-Err "Antigravity hook cleanup is incomplete; retaining the DCG binary."
  exit 1
}

if (Unconfigure-OmpExtension) { Write-Ok "Removed Oh My Pi extension" }

if (Unconfigure-CrushHook -RepoRoot (Get-DcgRepositoryRoot)) { Write-Ok "Removed Crush hook" }

if (Unconfigure-ReasonixHook -RepoRoot (Get-DcgRepositoryRoot)) { Write-Ok "Removed Reasonix hook" }

if (-not (Unconfigure-DroidHook -Binary $binary -RepoRoot (Get-DcgRepositoryRoot))) {
  Write-Err "Factory Droid hook cleanup is incomplete; retaining the DCG binary."
  exit 1
}

if (Test-Path $binary -PathType Leaf) {
  Remove-Item -Force -Path $binary
  Write-Ok "Removed $binary"
}

if (-not $KeepPath) {
  if (Remove-DcgFromUserPath -PathToRemove $Dest) {
    Write-Ok "Removed $Dest from User PATH"
  }
}

$nativeConfigDir = $null
$nativeConfigBase = $env:APPDATA
if ([string]::IsNullOrWhiteSpace($nativeConfigBase)) {
  $nativeConfigBase = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ApplicationData
  )
}
$nativeDataBase = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($nativeDataBase)) {
  $nativeDataBase = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::LocalApplicationData
  )
}

if (-not [string]::IsNullOrWhiteSpace($nativeConfigBase)) {
  $nativeConfigDir = Join-Path $nativeConfigBase "dcg"
  $nativeDataDir = if ([string]::IsNullOrWhiteSpace($nativeDataBase)) {
    Join-Path $HOME ".local\share\dcg"
  } else {
    Join-Path $nativeDataBase "dcg"
  }
  Remove-DcgStateDirectories -ConfigDir $nativeConfigDir -DataDir $nativeDataDir `
    -KeepConfig:$KeepConfig -KeepHistory:$KeepHistory
}

# dcg continues to honor its historical XDG-style paths on Windows. Clean them
# as a separate root unless they resolve to the same directory as native
# roaming/local AppData.
$legacyConfigDir = Join-Path $HOME ".config\dcg"
$legacyDataDir = Join-Path $HOME ".local\share\dcg"
$nativeConfigResolved = if ($null -ne $nativeConfigDir) {
  [System.IO.Path]::GetFullPath($nativeConfigDir)
} else {
  ""
}
$legacyConfigResolved = [System.IO.Path]::GetFullPath($legacyConfigDir)
if ($legacyConfigResolved -ine $nativeConfigResolved) {
  Remove-DcgStateDirectories -ConfigDir $legacyConfigDir -DataDir $legacyDataDir `
    -KeepConfig:$KeepConfig -KeepHistory:$KeepHistory
}

Write-Ok "Uninstall complete"
