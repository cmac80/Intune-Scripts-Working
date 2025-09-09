<#
.SYNOPSIS
  Copy Intune Proactive Remediations (deviceHealthScripts) that include a given source scope tag.
  The clones are created with the union of source + destination scope tags.

.DESCRIPTION
  - Detects your Graph cloud from your MgGraph context (Commercial, GCC, DoD).
  - Uses Microsoft Graph v1.0 when possible; falls back to beta if needed.
  - Resolves role scope tags (v1-first, beta fallback)..
  - Lists only remediations that include the specified Source scope tag.
  - Clone via interactive picker or exact name(s) with -RemediationName.
  - Clones include detection/remediation scripts and desired scope tags.

.PARAMETER SourceScopeTagName
  Display name of the scope tag to SEARCH for in existing remediations (e.g. "PRO"). Required.

.PARAMETER DestinationScopeTagName
  One or more destination scope tag display names to APPLY to the clone alongside the source tag
  (e.g. "PRO","CABN"). Required.

.PARAMETER RemediationName
  Optional one or more remediation display names to clone directly (exact, case-insensitive).
  If omitted, you’ll get an interactive picker of all remediations that contain the source tag.

.PREREQUISITES
  - Windows PowerShell 5.1 or PowerShell 7+
  - Microsoft Graph PowerShell SDK:
      Install-Module Microsoft.Graph -Scope CurrentUser
  - Connect to Graph with sufficient permissions (and RBAC to apply tags):
      Connect-MgGraph -Environment <Global|USGov|USGovDoD> `
"DeviceManagementScripts.ReadWrite.All", `
"DeviceManagementConfiguration.ReadWrite.All", `
"DeviceManagementRBAC.ReadWrite.All"

     - Your account must have rights to assign the destination scope tags.

.EXAMPLE
  # Interactive picker
  Copy-IntuneRemediationScript -SourceScopeTagName "PRO" -DestinationScopeTagName "PRO","CABN"

.EXAMPLE
  # Clone by name (skip picker)
  Copy-IntuneRemediationScript -SourceScopeTagName "PRO" -DestinationScopeTagName "PRO","CABN" `
                               -RemediationName "Send Compliance Log","Windows 11 Remediation Script"


#>

# ==== Cloud & API endpoints ====
$ctx = Get-MgContext
if (-not $ctx) { throw "Run Connect-MgGraph first (pick the correct -Environment)." }
$env = Get-MgEnvironment -Name $ctx.Environment

$GraphRoot = $env.GraphEndpoint                           # e.g. https://graph.microsoft.com | https://graph.microsoft.us | https://dod-graph.microsoft.us
$GraphV1   = "$GraphRoot/v1.0"
$GraphBeta = "$GraphRoot/beta"

# Prefer v1.0 for deviceHealthScripts; fallback to beta if listing is unavailable
function Test-DeviceHealthScriptsOn {
  param([Parameter(Mandatory)][string]$Base)
  try {
    $null = Invoke-MgGraphRequest -Method GET -Uri "$Base/deviceManagement/deviceHealthScripts?`$top=1" -ErrorAction Stop
    return $true
  } catch { return $false }
}
$GraphApi = if (Test-DeviceHealthScriptsOn -Base $GraphV1) { $GraphV1 } else { $GraphBeta }
Write-Host "Using Graph base for deviceHealthScripts: $GraphApi"

# ==== Helpers ====
function Get-AllPages {
  param([Parameter(Mandatory)][string]$Uri)
  $items = @()
  $resp  = Invoke-MgGraphRequest -Method GET -Uri $Uri
  if ($resp.value) { $items += $resp.value } else { return ,$resp }
  while ($resp.'@odata.nextLink') {
    $resp = Invoke-MgGraphRequest -Method GET -Uri $resp.'@odata.nextLink'
    $items += $resp.value
  }
  return $items
}

# Role scope tags: v1.0 probe then fallback to beta (tenants vary)
function Get-RoleScopeTags-V1ThenBeta {
  try {
    $rv1 = Invoke-MgGraphRequest -Method GET -Uri "$GraphV1/deviceManagement/roleScopeTags?`$select=id,displayName&`$top=999" -ErrorAction Stop
    if ($rv1.value) { return $rv1.value }
  } catch {}
  $rb  = Invoke-MgGraphRequest -Method GET -Uri "$GraphBeta/deviceManagement/roleScopeTags?`$select=id,displayName&`$top=999"
  return $rb.value
}

# Resolve source tag and destination tags -> IDs, and build a unique set to apply
function Resolve-ScopeTags {
  param(
    [Parameter(Mandatory)][string]  $SourceScopeTagName,
    [Parameter(Mandatory)][string[]]$DestinationScopeTagName
  )
  $tags = Get-RoleScopeTags-V1ThenBeta
  if (-not $tags) { throw "No scope tags returned from Graph (v1.0 or beta)." }

  $src = $tags | Where-Object { $_.displayName -ieq $SourceScopeTagName }
  if (-not $src) { throw "Source scope tag '$SourceScopeTagName' not found." }

  $dstIds = foreach($dn in $DestinationScopeTagName){
    $m = $tags | Where-Object { $_.displayName -ieq $dn }
    if (-not $m) { throw "Destination scope tag '$dn' not found." }
    $m.id
  }

  @{
    SrcId   = $src.id
    AllIds  = (@($src.id) + $dstIds | Select-Object -Unique)
    AllText = (@($SourceScopeTagName) + $DestinationScopeTagName | Select-Object -Unique) -join ", "
  }
}

# List ONLY remediations that have the source scope tag
function Get-SourceTaggedRemediations {
  param([Parameter(Mandatory)][string]$SourceTagId)
  $all = Get-AllPages -Uri "$GraphApi/deviceManagement/deviceHealthScripts?`$top=999"
  $all | Where-Object {
    $tags = @($_.roleScopeTagIds) | Where-Object { $_ }
    $tags -contains $SourceTagId
  }
}

# Fetch full remediation (may need beta for script content)
function Get-RemediationById {
  param([Parameter(Mandatory)][string]$Id)
  $full = Invoke-MgGraphRequest -Method GET -Uri "$GraphApi/deviceManagement/deviceHealthScripts/$Id"
  if (-not $full.detectionScriptContent -and $GraphApi -ne $GraphBeta) {
    try { $full = Invoke-MgGraphRequest -Method GET -Uri "$GraphBeta/deviceManagement/deviceHealthScripts/$Id" } catch {}
  }
  return $full
}

# ---- Name helpers  ----
function Normalize-ComparableName([string]$s){
  if ([string]::IsNullOrWhiteSpace($s)) { return "" }
  $s = $s -replace "[\u2010\u2011\u2012\u2013\u2014\u2212]", "-"   # dash variants -> hyphen-minus
  $s = $s -replace "[\u00A0]", " "                                # NBSP -> space
  $s = $s -replace "\s+", " "                                     # collapse whitespace
  $s = $s.Trim()
  return $s.ToLowerInvariant()
}
function Get-ExistingRemediationNames {
  $all = Get-AllPages -Uri "$GraphApi/deviceManagement/deviceHealthScripts?`$top=999"
  $all | ForEach-Object {
    $nm = $_.displayName; if ([string]::IsNullOrWhiteSpace($nm)) { $nm = $_.name }
    $nm
  }
}
function Name-Exists {
  param([Parameter(Mandatory)][string]$Name)
  $probe = Normalize-ComparableName $Name
  $existing = Get-ExistingRemediationNames | ForEach-Object { Normalize-ComparableName $_ }
  return ($existing -contains $probe)
}

# Prompt for a NEW (unique) name; accepts user input immediately if unique; keeps prompting only if duplicate/blank
function Read-UniqueRemediationName {
  param([string]$Default="")
  while ($true) {
    $nm = Read-Host ("Enter NEW name for the clone{0}" -f ($(if ($Default) { " [Default: $Default]" } else { "" })))
    if ([string]::IsNullOrWhiteSpace($nm)) { $nm = $Default }
    $nm = $nm.Trim('"', "'")
    if ([string]::IsNullOrWhiteSpace($nm)) { Write-Host "Name cannot be blank."; continue }
    if (Name-Exists -Name $nm) {
      Write-Host "A remediation named '$nm' already exists. Choose another." -ForegroundColor Yellow
      continue
    }
    return $nm
  }
}

# ---- Copy one remediation and set ALL requested scope tags ----
function Copy-OneRemediation {
  param(
    [Parameter(Mandatory)] $SourceListItem,   # from Get-SourceTaggedRemediations
    [Parameter(Mandatory)] [string] $NewName,
    [Parameter(Mandatory)] [string[]] $RoleScopeTagIds,
    [string] $RoleScopeTagNamesText = ""
  )

  $full = Get-RemediationById -Id $SourceListItem.id

  $body = @{
    displayName               = $NewName
    description               = ("Cloned from '{0}' on {1:u}" -f ($full.displayName ?? $full.name), (Get-Date))
    detectionScriptContent    = $full.detectionScriptContent
    remediationScriptContent  = $full.remediationScriptContent
    roleScopeTagIds           = $RoleScopeTagIds
  } | ConvertTo-Json -Depth 10

  # Create on preferred GraphApi; if it fails due to schema gaps, retry on beta
  try {
    $new = Invoke-MgGraphRequest -Method POST -Uri "$GraphApi/deviceManagement/deviceHealthScripts" -Body $body -ContentType "application/json" -ErrorAction Stop
  } catch {
    if ($GraphApi -ne $GraphBeta) {
      $new = Invoke-MgGraphRequest -Method POST -Uri "$GraphBeta/deviceManagement/deviceHealthScripts" -Body $body -ContentType "application/json"
    } else { throw }
  }

  # If tags didn’t stick, patch on beta as a backstop
  if (-not $new.roleScopeTagIds -or @($RoleScopeTagIds | Where-Object { $_ -notin $new.roleScopeTagIds }).Count -gt 0) {
    $patch = @{ roleScopeTagIds = $RoleScopeTagIds } | ConvertTo-Json
    Invoke-MgGraphRequest -Method PATCH -Uri "$GraphBeta/deviceManagement/deviceHealthScripts/$($new.id)" -Body $patch -ContentType "application/json" | Out-Null
  }

  if ([string]::IsNullOrWhiteSpace($RoleScopeTagNamesText)) { $RoleScopeTagNamesText = ($RoleScopeTagIds -join ",") }
  Write-Host ("Cloned: '{0}' - '{1}' (tags: {2})" -f ($full.displayName ?? $full.name), $NewName, $RoleScopeTagNamesText)
  return $new
}

# ---- Numbered picker  ----
function Select-RemediationByNumber {
  param([Parameter(Mandatory)]$Items)
  if (-not $Items -or $Items.Count -eq 0) { throw "No matching remediations found." }

  $view = $Items | ForEach-Object {
    $nm = $_.displayName; if ([string]::IsNullOrWhiteSpace($nm)) { $nm = $_.name }
    $_ | Select-Object `
      @{n='Id';e={$_.id}},
      @{n='Name';e={$nm}},
      @{n='Description';e={$_.description}},
      @{n='Raw';e={$_}}
  }

  $ordered = $view | Sort-Object Name
  Write-Host ""
  Write-Host "Remediations:"
  for ($i=0; $i -lt $ordered.Count; $i++) {
    $num = $i + 1
    Write-Host ("{0,3}. {1}" -f $num, $ordered[$i].Name)
  }
  Write-Host ""

  while ($true) {
    $choice = Read-Host ("Enter number 1-{0} (or Enter to cancel)" -f $ordered.Count)
    if ([string]::IsNullOrWhiteSpace($choice)) { return $null }
    if ($choice -as [int]) {
      $n = [int]$choice
      if ($n -ge 1 -and $n -le $ordered.Count) { return $ordered[$n-1].Raw }
    }
    Write-Host "Invalid selection."
  }
}

# ---- Main command: picker OR -RemediationName ----
function Copy-IntuneRemediationScript {
  [CmdletBinding(PositionalBinding=$true)]
  param(
    [Parameter(Mandatory, Position=0)]
    [string]   $SourceScopeTagName,

    [Parameter(Mandatory, Position=1)]
    [string[]] $DestinationScopeTagName,

    [Parameter()]
    [string[]] $RemediationName
  )

  $tags = Resolve-ScopeTags -SourceScopeTagName $SourceScopeTagName -DestinationScopeTagName $DestinationScopeTagName
  $list = Get-SourceTaggedRemediations -SourceTagId $tags.SrcId
  if ($list.Count -eq 0) { Write-Host "No remediations found with source tag '$SourceScopeTagName'."; return }

  # If names provided, process those directly
  if ($RemediationName) {
    foreach($rn in $RemediationName){
      $sel = $list | Where-Object {
        $nm = $_.displayName; if ([string]::IsNullOrWhiteSpace($nm)) { $nm = $_.name }
        $nm -ieq $rn
      }
      if (-not $sel) { Write-Warning "No remediation found (with source tag '$SourceScopeTagName') named '$rn'."; continue }

      $defaultName = if ([string]::IsNullOrWhiteSpace($sel.displayName)) { $sel.name } else { $sel.displayName }
      $newName = Read-UniqueRemediationName -Default $defaultName

      try {
        [void](Copy-OneRemediation -SourceListItem $sel -NewName $newName -RoleScopeTagIds $tags.AllIds -RoleScopeTagNamesText $tags.AllText)
      } catch {
        Write-Host "Clone failed: $($_.Exception.Message)"
      }
    }
    Write-Host "Done."
    return
  }

  # Interactive picker flow
  while ($true) {
    $sel = Select-RemediationByNumber -Items $list
    if ($null -eq $sel) { break }

    $resolvedName = if ([string]::IsNullOrWhiteSpace($sel.displayName)) { $sel.name } else { $sel.displayName }
    $newName = Read-UniqueRemediationName -Default $resolvedName

    try {
      [void](Copy-OneRemediation -SourceListItem $sel -NewName $newName -RoleScopeTagIds $tags.AllIds -RoleScopeTagNamesText $tags.AllText)
    } catch {
      Write-Host "Clone failed: $($_.Exception.Message)"
    }

    $again = (Read-Host "Clone another? (y/n)").Trim().ToLowerInvariant()
    if ($again -notin @('y','yes')) { break }
  }
  Write-Host "Done."
}

