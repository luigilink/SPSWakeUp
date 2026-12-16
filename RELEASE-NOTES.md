# SPSWakeUp - Release Notes

## [5.1.0] - 2026-12-16

### Added

- `-LoopbackMode` parameter: `BackConnectionHostNames` (default) or `DisableLoopbackCheck` (previous behavior) ([#51](https://github.com/luigilink/SPSWakeUp/issues/51)).
- `-RemoveDisableLoopbackCheck` parameter: removes `DisableLoopbackCheck` once all the host names are in `BackConnectionHostNames`. It is kept when the URL discovery failed.
- `-WhatIf` support on `SPSWakeUP.ps1`, to preview the loopback registry changes.
- Offline documentation: `README.html` and `docs\` are generated from the wiki and added to the release ZIP ([#52](https://github.com/luigilink/SPSWakeUp/issues/52)).
- Wiki: new pages (How it works, Prerequisites, Troubleshooting, Install without Internet, Release Process, Legacy versions) and a navigation sidebar ([#53](https://github.com/luigilink/SPSWakeUp/issues/53), [#54](https://github.com/luigilink/SPSWakeUp/issues/54)).
- Repository files: `SECURITY.md`, `.editorconfig`, `PSScriptAnalyzerSettings.psd1` and `.github\copilot-instructions.md` ([#62](https://github.com/luigilink/SPSWakeUp/issues/62), [#66](https://github.com/luigilink/SPSWakeUp/issues/66), [#67](https://github.com/luigilink/SPSWakeUp/issues/67)).
- CI: the Pester tests also run under Windows PowerShell 5.1 ([#63](https://github.com/luigilink/SPSWakeUp/issues/63)).

### Changed

- **BREAKING:** The loopback check is no longer disabled by default. The host names of Central Administration, the web applications and the HSNC are added to `BackConnectionHostNames`. Use `-LoopbackMode DisableLoopbackCheck` to keep the previous behavior.
- The loopback check is configured once by `SPSWakeUP.ps1`. `Disable-LoopbackCheck` is removed from `SPSWakeUp-pwsh.ps1`.
- `Get-SPSWebAppUrl`: the HOSTS entries skip the URLs whose host name is exactly the name of a farm server or its FQDN, for the web applications and the HSNC.
- Wiki rewritten (Home, Features, Getting Started, Usage) and `README.md` lightened ([#58](https://github.com/luigilink/SPSWakeUp/issues/58)).

### Removed

- `SPSWakeUP_README.md`, replaced by the generated `README.html`.
- `Getting-Started-Archive` and `Usage-archive` wiki pages, replaced by `Legacy-versions`.

### Migration

- To keep the previous loopback behavior, add `-LoopbackMode DisableLoopbackCheck` to the arguments of the scheduled task.
- After the first run on a server, restart the IISAdmin service or the server if a 401 status is returned.

## Changelog

A full list of changes in each version can be found in the [change log](CHANGELOG.md)
