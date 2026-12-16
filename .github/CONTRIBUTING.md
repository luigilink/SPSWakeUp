# SPSWakeUp - Contributing

Thanks for your interest in improving SPSWakeUp! Contributions of all kinds are welcome:
bug reports, feature requests, documentation, and pull requests.

## Before you start

- Search the [existing issues](https://github.com/luigilink/SPSWakeUp/issues) to avoid duplicates.
- For questions and ideas, open a [discussion](https://github.com/luigilink/SPSWakeUp/discussions).
- Read the [wiki](https://github.com/luigilink/SPSWakeUp/wiki) for usage, configuration, and the
  [Release Process](https://github.com/luigilink/SPSWakeUp/wiki/Release-Process).

## Reporting bugs and requesting features

Use the [issue templates](https://github.com/luigilink/SPSWakeUp/issues/new/choose) (bug report,
feature request, documentation request, improvement request) and fill in as much detail as possible.

## Pull requests

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and commits atomic; reference the issue being resolved (e.g. `Closes #123`).
3. Add or update the relevant Pester tests under `tests/` and make sure they pass locally:

   ```powershell
   Invoke-Pester -Path .\tests
   Invoke-ScriptAnalyzer -Path .\src -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
   ```

4. Add an entry to `CHANGELOG.md` describing what changed and how it affects users.
5. Update the wiki pages under `wiki/` when behaviour, parameters, or configuration change.
6. Open the pull request and complete the checklist in the PR template.

## Coding conventions

- Target Windows PowerShell 5.1+ and follow the existing SPS* toolkit style.
- The code lives in the `src\SPSWakeUp.Common` module, one function per file (`Public` and `Private`).
  `src\Scripts` holds the templates of the two scripts: `SPSWakeUP.ps1` orchestrates the run and
  `SPSWakeUp-pwsh.ps1` is the PowerShell 7 worker.
- Do not edit the generated scripts. Run `.\build\build.ps1` to build them in `dist\` (not committed). See [Repository and Build](https://github.com/luigilink/SPSWakeUp/wiki/Repository-and-Build).
- Follow `.editorconfig`: UTF-8 with BOM and CRLF for `.ps1`, `.psm1` and `.psd1`, LF for the other files.
- The version of the scripts is `ScriptVersion` in `build/build.psd1`, the version of the module is `ModuleVersion` in its manifest; see the [Release process](https://github.com/luigilink/SPSWakeUp/wiki/Release-Process).
