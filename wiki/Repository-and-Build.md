# Repository and Build

This page is for contributors and for administrators who want to choose between the scripts and the module. SPSWakeUp has one source and two ways to ship it.

## Script or module

| | Scripts (`SPSWakeUP.ps1`, `SPSWakeUp-pwsh.ps1`) | Module (`SPSWakeUp-Module`) |
|---|---|---|
| For | Running the warm-up on a WFE server, as a scheduled task | Calling the functions from your own scripts |
| Contains | The orchestration (actions, parameters, scheduled task) and every function it needs | The 22 public functions only |
| Install | Download the ZIP of the release or `Install-Script SPSWakeUP, SPSWakeUp-pwsh` (both: the launcher starts the PowerShell 7 worker only if it is next to it) | `Install-Module SPSWakeUp-Module -AllowPrerelease` |
| Release tag | `vX.Y.Z` (5.x) | `module-vX.Y.Z` (1.0.0 preview) |
| Offline servers | Everything is in the ZIP, see [Install without Internet](Install-without-Internet) | Needs the module files on the server |

For the warm-up of a farm, use the scripts. They are standalone: no module to install. The module does not replace them, it exposes the same functions.

## Layout

```
SPSWakeUp/
  src/
    SPSWakeUp.Common/       the module, the only place where the code lives
      Public/               one function per file, exported
      Private/              one function per file, internal
      SPSWakeUp.Common.psd1 manifest, ModuleVersion
    Scripts/                templates of the two scripts (parameters, orchestration)
  build/
    build.ps1               generates the scripts in dist/
    build.psd1              ScriptVersion and the functions embedded in each script
  tests/                    Pester tests
  wiki/                     this documentation
  dist/                     generated, not committed
```

`scripts/` no longer holds code. Never edit a generated script: change the module or the template, then build.

## Build

```powershell
./build/build.ps1
```

`build.ps1` copies each template to `dist/` and replaces the `SPSWakeUp.Common` region with the source of the functions listed in `build/build.psd1`. It also writes `ScriptVersion` in the `PSScriptInfo` block, in the help and in `$spsWakeupVersion`.

- The list of functions of each script is explicit, private dependencies included. The build fails when a script calls a module function that is not in its list.
- The generated files are UTF-8 with BOM and CRLF, and they are parsed before being written.
- The ZIP of the release has the same content as before (`SPSWakeUP.ps1`, `SPSWakeUp-pwsh.ps1`, `README.html` and `docs/`), so the existing scheduled tasks keep working.

The templates import the module when they run from `src/Scripts`. This lets you test a change without building. The generated scripts do not import anything.

## Use the module

```powershell
Install-Module -Name SPSWakeUp-Module -AllowPrerelease -Scope CurrentUser
Import-Module -Name SPSWakeUp-Module
Get-Command -Module SPSWakeUp-Module
```

The module needs Windows PowerShell 5.1 or later. Progress messages use `Write-Information`: add `-InformationAction Continue` to see them. The functions that change the server (HOSTS file, registry, scheduled task, proxy) support `-WhatIf` (see `Get-Help <function>`).

The module is a preview and its first release is not published yet. The scripts remain the supported way to run SPSWakeUp.

## Validate a change

```powershell
Invoke-Pester -Path .\tests
./build/build.ps1
Invoke-ScriptAnalyzer -Path .\dist -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-ScriptAnalyzer -Path .\src -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

To add a function: create `src/SPSWakeUp.Common/Public/<Name>.ps1` (or `Private/`), add public names to `FunctionsToExport` in the manifest, add it to the lists of `build/build.psd1` when a script calls it, then add its tests in `tests/SPSWakeUp.Functions.Tests.ps1`. See [Release Process](Release-Process) to publish a version.
