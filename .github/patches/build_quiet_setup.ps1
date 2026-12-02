param(
    [Parameter(Mandatory)] [string] $Source,
    [Parameter(Mandatory)] [string] $Msi,
    [Parameter(Mandatory)] [string] $Output,
    [string] $Icon
)

$ErrorActionPreference = 'Stop'
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$stage = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ('rdgen-quiet-setup-' + [guid]::NewGuid()))
Copy-Item -LiteralPath $Source -Destination "$stage/setup.cpp"
Copy-Item -LiteralPath $Msi -Destination "$stage/client.msi"
$resources = @('101 RCDATA "client.msi"')
if ($Icon) {
  Copy-Item -LiteralPath $Icon -Destination "$stage/setup.ico"
  $resources += '102 ICON "setup.ico"'
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$toolchain = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (!$toolchain -or !(Test-Path -LiteralPath $toolchain)) { throw 'MSVC x64 build tools were not found' }
$env:RDGEN_SETUP_VCVARS = $toolchain
Push-Location -LiteralPath $stage.FullName
try {
  $resources | Set-Content setup.rc -Encoding ascii
  @'
@echo off
call "%RDGEN_SETUP_VCVARS%" || exit /b 1
rc.exe /nologo /fo setup.res setup.rc || exit /b 1
cl.exe /nologo /O2 /W4 /EHsc /MT /utf-8 /DUNICODE /D_UNICODE setup.cpp setup.res /Fe:setup.exe /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" msi.lib shell32.lib ole32.lib uuid.lib advapi32.lib user32.lib || exit /b 1
mt.exe -nologo -inputresource:"setup.exe;#1" -out:"setup.manifest" || exit /b 1
findstr /c:requireAdministrator setup.manifest >nul
'@ | Set-Content build.cmd -Encoding ascii
  & $env:ComSpec /d /c build.cmd
  if ($LASTEXITCODE -ne 0) { throw "Setup compilation failed ($LASTEXITCODE)" }
  Copy-Item -LiteralPath setup.exe -Destination $Output
} finally {
  Pop-Location
}
