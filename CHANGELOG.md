# Change log for SPSWakeUp

The format is based on and uses the types of changes according to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

Module `SPSWakeUp.Common` ([issue #71](https://github.com/luigilink/SPSWakeUp/issues/71)):

- `src\SPSWakeUp.Common`: the functions of `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1` as a PowerShell module (one function per file, `Public` and `Private`)
- The duplicated functions of the two scripts are merged (`Add-SPSWakeUpEvent` uses the .NET event log API, `Disable-IEFirstRun` checks that the registry key exists)
- `Reset-SPSUrlDiscoveryState`, `Test-SPSUrlDiscoveryFailed` and `Get-SPSHostEntry` replace the script variables `$script:SPSUrlDiscoveryFailed` and `$hostEntries`
- `tests\SPSWakeUp.Common.Tests.ps1`: tests of the module manifest, the exported functions and the discovery state
- `Disable-IEFirstRun`, `Invoke-SPSAdminSite` and `Invoke-SPSAllSite` support `-WhatIf`. `Set-SPSProxySetting` requires `-BackupFile` for `Backup` and `Restore`. `Set-SPSLoopbackCheck` does not remove `DisableLoopbackCheck` when no host was discovered or the URL discovery failed. `Add-SPSWakeUpEvent` does not write when the source belongs to another log
- `pester.yml`: runs on `src\**` changes and analyzes `src\` with PSScriptAnalyzer
- The scripts in `scripts\` are not changed yet

Build script ([issue #72](https://github.com/luigilink/SPSWakeUp/issues/72)):

- `build.ps1`: generates `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1` in `dist\` from the module and the templates in `src\Scripts`
- `build.psd1`: explicit list of the functions embedded in each script. The build fails if a script calls a module function missing from the list
- The version is read from the module manifest and written in the PSScriptInfo block, the help and `$spsWakeupVersion`
- `tests\SPSWakeUp.Build.Tests.ps1`: tests of the generated scripts (encoding, version, embedded functions, missing function)
- `dist\` is ignored by git
- `-WhatIf` is honored for the power plan and for `Install-SPSWakeUP` in `SPSWakeUP.ps1`
- `SPSWakeUp-pwsh.ps1` checks the Admin URLs before disabling the proxy settings and ignores invalid host names of the JSON file

Tests ([issue #73](https://github.com/luigilink/SPSWakeUp/issues/73)):

- `tests\SPSWakeUp.Functions.Tests.ps1`: the function tests run against the module (SharePoint and Windows cmdlets are stubbed in the module scope, so they also run on macOS and Linux). `Set-SPSProxySetting` no longer touches the registry of the test machine
- `tests\SPSWakeUp.Scripts.Tests.ps1`: tests of the generated scripts (syntax, parameters identical to the templates, every called module function is embedded)
- `SPSWakeUP.Tests.ps1` and `SPSWakeUp-pwsh.Tests.ps1` are removed, they parsed `scripts\`. The Windows PowerShell 5.1 job and the PSScriptAnalyzer job are kept

### Changed

- Progress messages use `Write-Information` instead of `Write-Output` in the module and in the scripts ([issue #81](https://github.com/luigilink/SPSWakeUp/issues/81)). They no longer mix with the values returned by the functions. The scripts show them by default, so the console and the transcript are unchanged. `-InformationAction SilentlyContinue` hides them and `SPSWakeUP.ps1` passes it on to `SPSWakeUp-pwsh.ps1`. When the module is imported, add `-InformationAction Continue` to see them
- `SPSWakeUp-pwsh.ps1`, `Clear-SPSLog`, `Clear-HostsFileCopy` and `Invoke-SPSAdminWarmUp` use `[CmdletBinding()]`

## [5.1.0] - 2026-12-16

### Added

Wiki Documentation in repository - Add:

- wiki\How-it-works.md
- wiki\Prerequisites.md
- wiki\Troubleshooting.md
- wiki\Install-without-Internet.md
- wiki\Release-Process.md
- wiki\Legacy-versions.md
- wiki\_Sidebar.md: navigation sidebar for the GitHub wiki (issue [#54](https://github.com/luigilink/SPSWakeUp/issues/54))

Offline documentation ([issue #52](https://github.com/luigilink/SPSWakeUp/issues/52)):

- `README.html` and `docs\` are generated from the wiki with pandoc and added to the release ZIP
- `.github\scripts\build-offline-docs.sh` and `check-offline-docs.py`, and the assets in `.github\offline-docs\`
- `.github\workflows\docs.yml`: builds and checks the offline documentation on pull requests
- `release.yml`: builds and checks the offline documentation before creating the ZIP

Security policy ([issue #66](https://github.com/luigilink/SPSWakeUp/issues/66)):

- `SECURITY.md`: supported versions and private reporting through GitHub Security Advisories

Repository configuration ([issue #62](https://github.com/luigilink/SPSWakeUp/issues/62)):

- `.editorconfig`: UTF-8, LF, and BOM + CRLF for `.ps1`, `.psm1` and `.psd1`
- `PSScriptAnalyzerSettings.psd1`: used by the CI code quality job and documented in `CONTRIBUTING.md`

Repository configuration ([issue #63](https://github.com/luigilink/SPSWakeUp/issues/63)):

- `pester.yml`: new `test-ps51` job that runs the Pester tests under Windows PowerShell 5.1, and a `permissions` block for the test results check run
- `pester.yml` also runs when the workflow file changes

Repository configuration ([issue #67](https://github.com/luigilink/SPSWakeUp/issues/67)):

- `.github\copilot-instructions.md`: review checklist for the Copilot pull request reviews

SPSWakeUP.ps1 ([issue #51](https://github.com/luigilink/SPSWakeUp/issues/51)):

- `-LoopbackMode` parameter: `BackConnectionHostNames` (default) or `DisableLoopbackCheck` (previous behavior)
- `-RemoveDisableLoopbackCheck` parameter: removes `DisableLoopbackCheck` once all the host names are in `BackConnectionHostNames` (kept when the URL discovery failed)
- `-WhatIf` support on the script, to preview the loopback registry changes
- `Get-SPSHostName`, `Test-SPSServerHostName`, `Get-SPSBackConnectionHostName`, `Add-SPSBackConnectionHostName`, `Remove-SPSDisableLoopbackCheck` and `Set-SPSLoopbackCheck` functions

### Changed

SPSWakeUP.ps1 / SPSWakeUp-pwsh.ps1 ([issue #51](https://github.com/luigilink/SPSWakeUp/issues/51)):

- **BREAKING:** The loopback check is no longer disabled by default. The host names of Central Administration, the web applications and the HSNC are added to `BackConnectionHostNames`. Use `-LoopbackMode DisableLoopbackCheck` to keep the previous behavior.
- The loopback check is configured once by `SPSWakeUP.ps1`. `Disable-LoopbackCheck` is removed from `SPSWakeUp-pwsh.ps1`.
- `Get-SPSWebAppUrl`: the HOSTS entries skip the URLs whose host name is exactly the name of a farm server or its FQDN, for the web applications and the HSNC (previously a regular expression match on the web applications only).

Wiki Documentation in repository - Rewrite:

- wiki\Home.md
- wiki\Features.md
- wiki\Getting-Started.md
- wiki\Usage.md

README.md - Lighten ([issue #58](https://github.com/luigilink/SPSWakeUp/issues/58)):

- Keep the description, the notices and the quick links
- Remove the requirements, the architecture and the PowerShell Gallery sections, now in the wiki

### Removed

Wiki Documentation in repository - Replace by wiki\Legacy-versions.md:

- wiki\Getting-Started-Archive.md
- wiki\Usage-archive.md

([issue #53](https://github.com/luigilink/SPSWakeUp/issues/53))

`scripts\SPSWakeUP_README.md` - Replaced by the generated `README.html` ([issue #52](https://github.com/luigilink/SPSWakeUp/issues/52))

## [5.0.0] - 2026-09-01

### Removed

SPSWakeUP.ps1:

- **BREAKING:** Drop support for SharePoint Server 2016 and 2019 (both reached end of support on 14 July 2026). SPSWakeUp now targets **SharePoint Server Subscription Edition** only ([#49](https://github.com/luigilink/SPSWakeUp/issues/49)).
- Remove the deprecated `Microsoft.SharePoint.PowerShell` PSSnapin load path and the associated product-version detection from the SharePoint context initialization.
- Remove the now-unused `Get-SPSInstalledProductVersion` helper (and its test).

### Changed

SPSWakeUP.ps1:

- Load the `SharePointServer` module only, guarded by an explicit availability check that throws a clear error when the module is missing.
- Simplify the Search MinRole guard that was gated on `buildversion.major -ge 16` (always true on Subscription Edition).

SPSWakeUP.ps1 / SPSWakeUp-pwsh.ps1:

- Bump script version metadata and in-script version variables to `5.0.0`.

### Migration

- Users still running SharePoint Server 2016 or 2019 must stay on the previous release [v4.2.4](https://github.com/luigilink/SPSWakeUp/releases/tag/v4.2.4), which retains the legacy PSSnapin path.

## [4.2.4] - 2026-08-17

### Fixed

SPSWakeUP.ps1:

- Fix warm-up failing in **SSL offloading** architectures where the Web Front End listens in HTTP only (no 443 binding) while the Default zone public URL is HTTPS. SPSWakeUp now selects the local warm-up scheme from the zone's real IIS bindings (`ServerBindings` / `SecureBindings`) instead of the offloaded public URL ([#46](https://github.com/luigilink/SPSWakeUp/issues/46)).

### Added

SPSWakeUP.ps1:

- Add `Get-SPSPreferredUrl` helper that, for a given web application and zone, chooses the protocol (and host header/path) from the IIS `ServerBindings`/`SecureBindings`: HTTP when an HTTP ServerBinding exists (covers SSL offloading), HTTPS otherwise. Falls back to the original URL when bindings cannot be read, preserving previous behaviour for farms without offloading.

### Changed

SPSWakeUP.ps1:

- Refactor `Get-SPSWebAppUrl` and `Get-SPSSitesUrl` (and the Default-zone authentication URL construction, including the PowerShell 7 handoff) to build warm-up URLs through `Get-SPSPreferredUrl`.

SPSWakeUP.ps1 / SPSWakeUp-pwsh.ps1:

- Bump script version metadata and in-script version variables to `4.2.4`.

### Tests

- Add Pester tests for `Get-SPSPreferredUrl` covering SSL offloading (HTTP ServerBinding only), full HTTPS (SecureBindings only), pure HTTP, path preservation, and the no-bindings fallback.

## [4.2.3] - 2026-07-07

### Changed

- Bump `actions/checkout` to `v7` across all workflows (`release.yml`, `pester.yml`, `wiki.yml`), replacing the previous `v4`/`v3` pins that relied on the deprecated Node.js runtime ([#42](https://github.com/luigilink/SPSWakeUp/issues/42)).
- Bump `actions/upload-artifact` to `v7` and `softprops/action-gh-release` to `v3` in the CI workflows ([#42](https://github.com/luigilink/SPSWakeUp/issues/42)).
- `release.yml`: build the release ZIP from the **contents** of `scripts/` instead of the folder itself, so `SPSWakeUP.ps1`, `SPSWakeUp-pwsh.ps1` and `SPSWakeUP_README.md` are extracted at the archive root ([#42](https://github.com/luigilink/SPSWakeUp/issues/42)).

SPSWakeUP.ps1 / SPSWakeUp-pwsh.ps1:

- Bump script version metadata and in-script version variables to `4.2.3`.

## [4.2.2] - 2026-05-18

### Changed

SPSWakeUP.ps1 / SPSWakeUp-pwsh.ps1:

- Bump script version metadata and in-script version variables to `4.2.2`.

### Fixed

SPSWakeUP.ps1:

- Fix scheduled task action argument construction in `Install-SPSWakeUP` by quoting the `-File` script path, so installations work when the script path contains spaces.

### Tests

- Add regression test in `tests/SPSWakeUP.Tests.ps1` to assert scheduled task `ActionArguments` uses a quoted script path for `-File`.

### Documentation

- Update `README.md` and wiki pages (`Home.md`, `Features.md`, `Getting-Started.md`, `Usage.md`) to specify deployment guidance: run/install on Web Front End (WFE) servers and do not run/install on Search MinRole servers.

## [4.2.1] - 2026-05-06

### Added

- Add new PowerShell 7 worker script: `scripts/SPSWakeUp-pwsh.ps1`.
- Add new Pester test suite for the PS7 worker script: `tests/SPSWakeUp-pwsh.Tests.ps1`.
- Add hybrid execution model:
  - `SPSWakeUP.ps1` orchestrates install/uninstall, SharePoint URL collection, and compatibility logic.
  - `SPSWakeUp-pwsh.ps1` executes warm-up web requests with PowerShell 7 features.
- Add automatic fallback to Windows PowerShell 5.1 warm-up flow when PowerShell 7 (`pwsh`) is not available.
- Add JSON handoff file (`SPSWakeUp_urls.json`) generated by `SPSWakeUP.ps1` and consumed by `SPSWakeUp-pwsh.ps1`.
- Add PowerShell version output in warm-up summary reports for both script flows.
- Add PSGallery publishing of both scripts in `.github/workflows/release.yml`.

### Changed

SPSWakeUP.ps1:

- Update script version metadata and in-script version variables to `4.2.0`.
- Rework `Default` and `AdminSitesOnly` actions to:
  - collect SharePoint URLs in the main script,
  - launch `SPSWakeUp-pwsh.ps1` when PowerShell 7 is available,
  - fallback to the existing PowerShell 5.1 warm-up functions otherwise.
- Load SharePoint context for all actions requiring SharePoint cmdlets (`Install`, `Uninstall`, `Default`, `AdminSitesOnly`).

Documentation:

- Update `README.md` with two-script architecture and PowerShell Gallery installation guidance for both scripts.
- Add optional `PowerShell 7.x` prerequisite section in `README.md` with official Microsoft installation source URL.
- Update wiki pages (`Home.md`, `Features.md`, `Getting-Started.md`, `Usage.md`) to reflect hybrid execution and fallback behavior.
- Update `tests/README.md` with PS7 test execution examples and code coverage paths for both scripts.

Tests/CI:

- Update `tests/SPSWakeUP.Tests.ps1` to assert companion script presence (`SPSWakeUp-pwsh.ps1`).
- Update `.github/workflows/pester.yml` to run `PSScriptAnalyzer` on the full `scripts` folder (both scripts).

### Fixed

SPSWakeUP.ps1:

- Fix null-valued expression warning during install path (`You cannot call a method on a null-valued expression`) by ensuring `hostEntries` is initialized when `Get-SPSWebAppUrl` is called outside `Invoke-SPSAllSite`.
- Replace PowerShell 7-only null-conditional syntax in orchestrator path with PowerShell 5.1-compatible command resolution logic for `pwsh` discovery.

SPSWakeUp-pwsh.ps1:

- Add `-SkipCertificateCheck` for PowerShell 7 web requests in warm-up/authentication paths.
- Add `-AllowUnencryptedAuthentication` where `UseDefaultCredentials` is used against HTTP endpoints to prevent PS7 authentication blocking.
- Refactor `Invoke-WebRequest` calls to use splatting and add `Get-SPSAuthWebSession` helper for authentication session bootstrap.
- Replace non-ASCII dashes in warning messages with ASCII characters to satisfy analyzer encoding checks.
- Fix `PSScriptInfo` GUID format to a valid GUID value for script publishing compatibility.

Code quality:

- Resolve `PSUseDeclaredVarsMoreThanAssignments` warning in `SPSWakeUP.ps1` by switching local `hostEntries` initialization to `Set-Variable` in `Get-SPSWebAppUrl`.
- Run `PSScriptAnalyzer` with no remaining Error/Warning findings on the `scripts` folder.

## [4.1.3] - 2026-05-06

### Added

Implement Pester tests for script functionality, resource management, and security practices:

- .github/workflows/pester.yml
- tests/SPSWakeUP.Tests.ps1
- tests/README.md

### Fixed

SPSWakeUP.ps1:

- Fix variable name inconsistency in Invoke-SPSWebRequest — $webApp was assigned but $webapp (different case) was used when constructing the webSession authentication URL, causing the URL to be built from a null reference.

- The term 'Clear-SPSLog' is not recognized as the name of a cmdlet ([issue #34](https://github.com/luigilink/SPSWakeUp/issues/34)).
- Fix function name typo: Disable-IEFirsRun → Disable-IEFirstRun.
- Fix undefined variable bug in Get-SPSSitesUrl by removing unused $AllSites check.
- Fix inconsistent output methods by replacing Write-Host with Write-Output in Set-SPSProxySetting function.
- Fix bug in Remove-SPSSheduledTask where a caught exception left $TaskFolder unassigned, causing a second unhandled error on the next statement — added early return in the catch block.
- Fix Get-SPSInstalledProductVersion returning .FileVersion string instead of the FileVersionInfo object — callers use .ProductMajorPart and .ProductBuildPart which are FileVersionInfo properties, not string properties. Returning a string caused both to resolve as $null, and $null -le 12999 evaluates to $true in PowerShell (null coerces to 0), so the SharePoint 2013 PSSnapin branch was always taken regardless of the installed version. Updated [OutputType] to [System.Diagnostics.FileVersionInfo].

### Changed

SPSWakeUP.ps1:

- Add COM object cleanup with ReleaseComObject in Add-SPSSheduledTask and Remove-SPSSheduledTask functions to prevent memory leaks.
- Add Remove-Variable for sensitive data (passwords, credentials) to reduce security exposure in memory.
- Add runspace job cleanup with Pipe.Dispose() in Invoke-SPSWebRequest to prevent memory leaks in multi-threading operations.
- Add module import check before Import-Module SharePointServer to prevent unnecessary re-imports.
- Improve resource management with proper cleanup in finally blocks and early exit scenarios.
- Cache $webapp.GetResponseUri('Default').AbsoluteUri result into $responseUri in Get-SPSWebAppUrl to avoid redundant method calls per loop iteration.
- Replace -Include with -Filter parameter in Get-ChildItem call in Clear-SPSLog for filesystem-level filtering and better performance.
- Replace -Include with -Filter parameter in Get-ChildItem call in Clear-HostsFileCopy and remove intermediate $extension variable.
- Replace single-use $Now intermediate variable with inline (Get-Date).AddDays(-$days) in Clear-SPSLog.
- Remove redundant $null -ne $file null guard inside foreach loop in Clear-SPSLog — Get-ChildItem never emits null items.
- Replace $Jobs and $Results array accumulation (@() + +=) with [System.Collections.Generic.List[object]]::new() and .Add() in Invoke-SPSWebRequest to avoid O(n²) array copy overhead on large URL sets.
- Remove $Host.UI.RawUI.WindowTitle assignment from initialization section.
- Remove unused Get-SPSVersion function.
- Add [CmdletBinding(SupportsShouldProcess)] and $PSCmdlet.ShouldProcess() guards to Remove-SPSSheduledTask and Set-SPSProxySetting to satisfy PSUseShouldProcessForStateChangingFunctions and enable -WhatIf/-Confirm support.
- Rename Invoke-SPSAdminSites → Invoke-SPSAdminSite, Invoke-SPSAllSites → Invoke-SPSAllSite, Set-SPSProxySettings → Set-SPSProxySetting to comply with PSUseSingularNouns convention.

Update release.yml to clarify workflow purpose

## [4.1.2] - 2026-02-10

### Fixed

SPSWakeUP.ps1:

- Add UseBasicParsing param in Invoke-WebRequest CmdLet ([issue #35](https://github.com/luigilink/SPSWakeUp/issues/35)).

## [4.1.1] - 2025-09-29

### Fixed

SPSWakeUP.ps1:

- Add new function:

  - Disable-IEFirsRun | Add registry key DisableFirstRunCustomize ([issue #32](https://github.com/luigilink/SPSWakeUp/issues/32)).

## [4.1.0] - 2025-09-10

### Added

SPSWakeUP.ps1:

- Add new function:

  - Set-SPSProxySetting | Backup, Disable and Restore IE Proxy Settings ([issue #26](https://github.com/luigilink/SPSWakeUp/issues/26)).

Add README.md file for Installation guide in package release ([issue #25](https://github.com/luigilink/SPSWakeUp/issues/25)).

### Changed

SPSWakeUP.ps1:

- Use $PSScriptRoot instead of $MyInvocation.MyCommand.Definition
- Use [System.Diagnostics.FileVersionInfo]::GetVersionInfo instead of Get-Command
- Use Exit instead of Break
- Remove UseBasicParsing param in Invoke-WebRequest CmdLet ([issue #27](https://github.com/luigilink/SPSWakeUp/issues/27)).

## [4.0.1] - 2025-07-03

### Changed

SPSWakeUP.ps1:

- Add Try-Catch exception in Invoke-SPSWebRequest function
- Remove $TaskTrigger1.Repetition.Duration and $TaskTrigger1.Repetition.Interval

ISSUE_TEMPLATE:

- Add missing versions in 1_bug_report.yml file

### Fixed

SPSWakeUP.ps1:

- Resolve Error 503 Server Unavailable during Invoke-WebRequest with topology.svc
  ([issue #20](https://github.com/luigilink/SPSWakeUp/issues/20)).
- Resolve No Central Admin Service Instance running on server
  ([issue #22](https://github.com/luigilink/SPSWakeUp/issues/22)).

## [4.0.0] - 2025-04-09

### Added

Wiki Documentation in repository - Add:

- wiki\Getting-Started-Archive.md
- wiki\Usage-Archive.md

### Changed

Wiki Documentation in repository - Update with new parameters:

- wiki\Getting-Started.md
- wiki\Usage.md

SPSWakeUP.ps1:

- BREAKING CHANGE - Add new parameter Action
- Add new function:

  - Add-SPSWakeUpEvent | Logs events to the Windows Event Viewer under a custom log named SPSWakeUp.
  - Get-SPSInstalledProductVersion | Retrieves the version of the installed SharePoint product by checking the Microsoft.SharePoint.dll file.
  - Install-SPSWakeUP | Installs the SPSWakeUp script by creating a scheduled task and configuring necessary permissions for the specified user.
  - Invoke-SPSWebRequest | Sends HTTP requests to SharePoint URLs in a multi-threaded manner to warm up the sites.
  - Invoke-SPSAdminSite | Sends HTTP requests to SharePoint Admin URLs to warms up SharePoint Central Administration site Pages.

- BREAKING CHANGE - Remove function:

  - Write-LogException
  - Add-PSSharePoint

- BREAKING CHANGE - Rename function:

  - Add-SPSTask => Add-SPSSheduledTask
  - Remove-SPSTask => Remove-SPSSheduledTask

## [3.0.3] - 2025-04-08

### Added

Wiki Documentation in repository - Add:

- wiki\Home.md
- wiki\Getting-Started.md
- wiki\Usage.md
- .github\workflows\wiki.yml

### Changed

SPSWakeUP.ps1:

- Add PSScriptInfo for PSGallery
- Remove spwakeup.com url or update with github project url

### Fixed

Script published in PS Gallery #16 as suggested by DennisL68 in ([issue #16](https://github.com/luigilink/SPSWakeUp/issues/16))

## [3.0.2] - 2024-12-16

### Changed

- CONTRIBUTING.md add new line top respect mardown file best practices
- SPSWakeUP.ps1:
  - Update NOTES
  - Review Indentation

## [3.0.1] - 2024-10-10

### Added

- README.md
  - Add code_of_conduct.md badge
- Add CODE_OF_CONDUCT.md file
- Add Issue Templates files:
  - 1_bug_report.yml
  - 2_feature_request.yml
  - 3_documentation_request.yml
  - 4_improvement_request.yml
  - config.yml

### Changed

- Rename folder Scripts to scripts

### Fixed

- Increase major version to 3.x.x as suggested by DennisL68 in ([issue #17](https://github.com/luigilink/SPSWakeUp/issues/17))

## [2.7.2] - 2023-06-15

### Changed

- SPSWakeUP.ps1
  - BREAKING CHANGE: Remove Add-HostsEntry function
  - Using the CmdLet Add-Content for update HOSTS file

## [2.7.1] - 2023-05-10

### Changed

- SPSWakeUP.ps1
  - Add ErrorAction parameter for SPWeb CmdLet
- release.yml
  - Use softprops/action-gh-release@v1 action for release step
  - Add github.ref for release name
  - Remove actions/upload-artifact@v3

### Added

- Add RELEASE-NOTES.md file

## [2.7.0] - 2023-05-08

### Changed

- README.md
  - BREAKING CHANGE: Windows Management Framework 5.0 is required
  - Remove SharePoint Server 2013 from supported versions
- Remove azure-pipelines.yml and SPSWakeUp.psd1 files
- SPSWakeUP.ps1
  - BREAKING CHANGE: Remove InputFile and OnlyRootWeb switch parameters and update examples
  - Add Transcript boolean parameter and update examples
  - BREAKING CHANGE: Remove logging functions and logging variables
  - Replace Write-LogContent function with Write-Output CmdLet
  - BREAKING CHANGE: Remove functions :
    - Add-RASharePoint, Add-SystemWeb, Disable-IEESC, Disable-IEFirstRun,
    - Backup-HostsFile, Restore-HostsFile, Add-SPSSitesUrl, Get-SPSHSNCUrl
  - Update Disable-LoopbackCheck, Add-HostsEntry, Get-SPSSitesUrl and Get-SPSWebAppUrl functions
  - Remove unnecessary comments
  - Add Get-SPSAdminUrl function to improve central admin urls warmup

## [2.6.1] - 2023-01-18

### Changed

- SPSWakeUp.ps1
  - Replaced if-elseif-else logic with pseudo ternary operator to get throttle value.

## [2.6.0] - 2022-10-27

### Added

- Add release.yml file

### Changed

- SPSWakeUP.ps1
  - Update SPSWakeUp Version
- README.md
  - Add SharePoint Server Subscription Edition support
  - Remove SharePoint 2010 support
  - Update minimum PowerShell version supported

## [2.5.1] - 2022-10-14

### Changed

- SPSWakeUP.ps1
  - Remove duplicate entries before writing in HOSTS File

## [2.5.0] - 2021-07-21

### Changed

- SPSWakeUP.ps1
  - Check if Web Application Url contains One of SPServer and remove it from HOSTS

## [2.4.0] - 2020-02-20

### Added

- SPSWakeUP.ps1
  - Add Uninstall and OnlyRootWeb parameters
  - Add Remove-SPSTask function
  - Add reporting: Memory Usage for each worker process

### Changed

- SPSWakeUP.ps1
  - Update Get-SPSSitesUrl function with Service Application Urls and SPWeb urls

### Removed

- SPSWakeUP.ps1
  - Remove functions: Get-SPSWebRequest, Add-IETrustedSite and Clear-IECache
- README.md
  - Remove Internet Explorer information

## [2.3.1] - 2020-02-20

### Changed

- SPSWakeUP.ps1
  - Fix issue "You cannot call a method on a null-valued expression" when InstallAccount variable is null

## [2.3.0] - 2019-11-27

### Changed

- README.md
  - Add SharePoint 2019 support
- SPSWakeUP.ps1
  - Remove sitemaster-[GUID] urls in Get-SPSSitesUrl and Get-SPSHSNCUrl functions
  - For SharePoint 2016 or higher, check if local server has Search MinRole
  - Check if HOSTS File already contains Urls of All Web Applications or HSNC
  - Security Fix: Change UserName and Password parameters by InstallAccount parameter

### Removed

- Remove Modules folder

## [2.2.1] - 2019-11-27

### Changed

- README.md
  - Latest release date, Total downloads and Issues opened
- SPSWakeUP.ps1
  - Add Try-Catch exception in Get-SPSThrottleLimit function
  - Fix issue on Get-SPSThrottleLimit when CimInstance returns an array

### [2.2.0] - 2018-03-07

### Changed

- SPSWakeUP.ps1
  - Support of Form Based Authentication (XML element removed from SPSWakeUP.xml)
  - Update description of script
- Readme.md
  - Add Download link for latest release

### Added

- Add SPSWakeUp.psd1 file to replace xml file
- SPSWakeUP.ps1
  - Add Write-VerboseMessage function
  - Add UserName and Password parameter for installation process
  - Update ps1 for the input file psd1
  - Update parameter of script
- Improved code styling by following PowerShell guidelines:
  - Changing alias to its full content
  - Function Names Must Use Approved Verbs
  - Using Named Parameters Instead of Positional Parameters
  - Rename logfolder by scriptRootPath
  - Remove variable not used

### Removed

- SPSWakeUP.ps1
  - Remove all global variables
  - Remove Get-SPSUserPassword function
  - Remove mailLogContent variable
  - Rename Add-LogContent function to Write-LogContent
- Remove SPSWakeUP.xml file
- Remove Internet Explorer warmup in ps1 and psd1 files

### [2.1.4] - 2016-10-14

### Changed

- SPSWakeUP.ps1
  - Fix Exception log
  - Update function Get-SPSWebAppUrl: Check if url contains computername
  - Check if hostEntries variable is not null before change HOST system file
  - Improved code styling by following PowerShell guidelines

### Removed

- SPSWakeUP.xml
  - Delete CustomUrls and ExcludeUrls XML Elements
  - Delete FBA.ServiceAccount XML Element

### [2.1.3] - 2016-10-13

### Added

- SPSWakeUP.ps1
  - Add functions: Get-SPWebServicesUrl, Backup-HostsFile, Restore-HostsFile and Clear-HostsFileCopy
  - Add variables for HOSTS and Backup Hosts file with today's date: hostsFile and hostsFileCopy
  - Improved code styling by following PowerShell guidelines

### [2.1.2] - 2016-10-12

### Added

- SPSWakeUP.ps1
  - Add psVersion variable that contains the actual PowerShell version
  - Add function Get-SPSVersion
  - Check support between PSVersion and SharePoint Server 2010
  - Improved code styling by following PowerShell guidelines

### [2.1.1] - 2016-10-11

### Added

- Initial public release of SPSWakeUp on Github
- SPSWakeUP.ps1
  - All Supported version of SharePoint (2010, 2013 and 2016)
  - Automatic Installation in Task Scheduler
  - Multi-Threading for better performance
  - Output-Cache for Publishing Sites
  - Works with FBA if Windows authentication is enabled on the same web application
  - Use Internet Explorer to download JS, CSS and Pictures files
  - All site collection (HSNC include) for all web applications are included in warm-up
  - Disable IE ESC, Disable LoopBackCheck : _Secure_ or _Less Secure_,
  - Add Web application Urls in HOSTS file and in Internet Options Security,
  - Add User Account in User Policy for Each Web Application,
  - Clear Cache Internet Explorer.
  - Logging: Log script results in log file, Cleaning log files after 30 days by default.
- SPSWakeUP.xml
  - Email notifications : SMTP settings
  - Add or/and remove urls from warm-up
  - Central Administration can be include or exclude
