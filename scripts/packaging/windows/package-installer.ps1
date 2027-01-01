[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $BinDir,
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [Parameter(Mandatory = $true)] [string] $Version,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$') {
    throw "Invalid semver: $Version"
}
if (-not (Test-Path -LiteralPath $BinDir -PathType Container)) {
    throw "Binary directory does not exist: $BinDir"
}

$packageRoot = Join-Path (Join-Path $OutDir 'Sparkflow-windows-x64') ''
if (Test-Path -LiteralPath $packageRoot) {
    Remove-Item -LiteralPath $packageRoot -Recurse -Force
}
New-Item -ItemType Directory -Path (Join-Path $packageRoot 'bin') -Force | Out-Null

$binaryNames = @(
    'sparkflow-bar.exe',
    'sparkflow-helper.exe',
    'sparkflow-wasm-host.exe',
    'sparkflow-script-host.exe',
    'sparkflow-studio.exe'
)
foreach ($name in $binaryNames) {
    $source = Join-Path $BinDir $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Required binary missing: $source"
    }
    Copy-Item -LiteralPath $source -Destination (Join-Path $packageRoot "bin/$name") -Force
}

$parts = $Version -split '\.'
$appxVersion = "$($parts[0]).$($parts[1]).$($parts[2]).0"
$escapedVersion = [System.Security.SecurityElement]::Escape($Version)
$appxManifest = @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Sparkflow" Publisher="CN=Sparkflow" Version="$appxVersion" />
  <Properties>
    <DisplayName>Sparkflow</DisplayName>
    <PublisherDisplayName>Sparkflow</PublisherDisplayName>
    <Description>Sparkflow local-first workflow runtime</Description>
    <Logo>Assets\\StoreLogo.png</Logo>
  </Properties>
  <Resources><Resource Language="en-us" /></Resources>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.22631.0" />
  </Dependencies>
  <Applications>
    <Application Id="Sparkflow" Executable="bin\\sparkflow-bar.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" AppListEntry="none" DisplayName="Sparkflow" Description="Sparkflow" Square150x150Logo="Assets\\StoreLogo.png" Square44x44Logo="Assets\\StoreLogo.png" />
    </Application>
  </Applications>
</Package>
"@
Set-Content -LiteralPath (Join-Path $packageRoot 'AppxManifest.xml') -Value $appxManifest -Encoding utf8

$inno = @"
#define MyAppName "Sparkflow"
#define MyAppVersion "$escapedVersion"
#define MyAppPublisher "Sparkflow"
#define MyAppExeName "sparkflow-bar.exe"

[Setup]
AppId={{A5D1C96D-DB6A-4C5E-8D1E-6E5A0A8A0001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\\Sparkflow
DisableProgramGroupPage=yes
OutputBaseFilename=Sparkflow-{#MyAppVersion}-windows-x64
ArchitecturesInstallIn64BitMode=x64
Compression=lzma
SolidCompression=yes

[Files]
Source: "bin\\*"; DestDir: "{app}\\bin"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "AppxManifest.xml"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\\Sparkflow"; Filename: "{app}\\bin\\{#MyAppExeName}"
"@
Set-Content -LiteralPath (Join-Path $packageRoot 'sparkflow.iss') -Value $inno -Encoding utf8

$metadata = [ordered]@{
    product = 'Sparkflow'
    platform = 'windows'
    architecture = 'x64'
    version = $Version
    appx_version = $appxVersion
    binaries = $binaryNames
    dry_run = [bool]$DryRun
}
$metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $packageRoot 'release-metadata.json') -Encoding utf8

$checksumPath = [IO.Path]::GetFullPath((Join-Path $packageRoot 'checksums.sha256'))
$lines = @()
$rootResolved = (Resolve-Path -LiteralPath $packageRoot).Path.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
Get-ChildItem -LiteralPath $packageRoot -File -Recurse | Sort-Object FullName | ForEach-Object {
    if ($_.FullName -eq $checksumPath) { return }
    $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $relative = $_.FullName.Substring($rootResolved.Length).TrimStart([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar).Replace('\', '/')
    $lines += "$hash  $relative"
}
Set-Content -LiteralPath $checksumPath -Value ($lines -join [Environment]::NewLine) -Encoding ascii

Write-Output "Packaged $packageRoot"
