# Copilot instructions for SPSWakeUp

SPSWakeUp is a PowerShell script that warms up SharePoint on-premises servers. It runs with elevated rights, from a scheduled task, and changes the HOSTS file, the registry and the scheduled task of the server. `SPSWakeUP.ps1` runs in Windows PowerShell 5.1 and starts `SPSWakeUp-pwsh.ps1`, a PowerShell 7 worker. The code lives in the module `src/SPSWakeUp.Common`; `build.ps1` generates the two scripts in `dist/` (not committed) from the templates in `src/Scripts`. When you review a pull request, look for correctness and safety first.

## What to check, in this order

1. **System changes must fail safe.** A HOSTS entry, a registry value or a scheduled task must never be written or removed from a missing, blank or malformed input. When the URL discovery fails, nothing may be removed (see `$script:SPSUrlDiscoveryFailed`).
2. **`-WhatIf` and `ShouldProcess`.** A function that changes the state of the server must support `ShouldProcess`, and the warm-up must not run under `-WhatIf`.
3. **Host names.** Compare the short name, the FQDN and the case. A host name that is the name of a farm server, such as `http://SERVERNAME:5555` for Central Administration, must never be added to the HOSTS file.
4. **Windows PowerShell 5.1.** Flag syntax and cmdlets that exist only in PowerShell 7 in `SPSWakeUP.ps1`, errors that do not stop the code (`-ErrorAction Stop` in a `try`), `$null` in pipelines, a single item that is not an array, and a file that is not UTF-8 with a BOM and CRLF.
5. **Tests.** Flag a test that passes for the wrong reason, a weak assertion, or a state shared between tests.

## Rules of the repository

- No customer, server or account data in code, tests or documentation. Fixtures use `contoso`.
- Do not edit generated scripts. A function called by a script must be in its list in `build/build.psd1`.
- Documentation is in English and lives in `wiki/`. Code comments are kept short.

## Do not comment on

Style, naming, formatting, Markdown, the wording of documentation, the CI workflows, `CHANGELOG.md`, or anything you cannot back with a concrete input.
