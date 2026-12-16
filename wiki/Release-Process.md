# Release Process

This page documents how to ship a new version of SPSWakeUp. A `v*` git tag triggers the GitHub release workflow.

## Versioning policy

SPSWakeUp follows [Semantic Versioning 2.0](https://semver.org/spec/v2.0.0.html).

| Bump | When |
|---|---|
| MAJOR (X.0.0) | Breaking change: a removed parameter or action, a dropped SharePoint version, a change in the layout of the scripts. |
| MINOR (X.Y.0) | New backward-compatible feature. |
| PATCH (X.Y.Z) | Bug fix or documentation-only change. |

## Release checklist

### 1. Bump the version

The version is written **once**, in `ModuleVersion` of `src/SPSWakeUp.Common/SPSWakeUp.Common.psd1`. `build.ps1` writes it in both scripts (`.VERSION` in the `PSScriptInfo` block, `Version:` in the notes and `$spsWakeupVersion`).

### 2. Update `CHANGELOG.md`

Move the `[Unreleased]` block to a dated section for the version being released and keep an empty `[Unreleased]` heading on top.

### 3. Replace `RELEASE-NOTES.md`

`RELEASE-NOTES.md` is used **verbatim** as the body of the GitHub release. It holds only the section of the version being released.

### 4. Validate locally

```powershell
Invoke-Pester -Path .\tests
Invoke-ScriptAnalyzer -Path .\scripts
```

### 5. Commit on a release branch

```bash
git checkout -b release/X.Y.Z
git add -A
git commit -m "release: vX.Y.Z"
git push -u origin release/X.Y.Z
```

Open a pull request, review, merge to `main`.

### 6. Tag from `main`

```bash
git checkout main
git pull
git tag vX.Y.Z
git push origin vX.Y.Z
```

The `release.yml` workflow runs. It:

1. Builds the two scripts with `build.ps1` in `dist/`.
2. Builds the offline documentation from `wiki/` with pandoc (`README.html` and `docs/` in `dist/`) and checks its links.
3. Packages the content of `dist/` in `SPSWakeUp-vX.Y.Z.zip`.
4. Publishes a GitHub release with `RELEASE-NOTES.md` as the body, and attaches the ZIP and `LICENSE`.
5. Publishes `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1` to the PowerShell Gallery with `Publish-Script`.

### 7. Verify

- **Releases**: <https://github.com/luigilink/SPSWakeUp/releases>: the release has the expected body and ZIP.
- **Actions**: <https://github.com/luigilink/SPSWakeUp/actions>: `release.yml` and `pester.yml` are green.
- **PowerShell Gallery**: <https://www.powershellgallery.com/packages/SPSWakeUP>: both scripts show the new version.
- **Wiki**: <https://github.com/luigilink/SPSWakeUp/wiki>: `wiki.yml` synced the changes of `wiki/`.

## Wiki

`wiki.yml` copies the files of `wiki/` to the GitHub wiki. It adds and updates pages, but it **does not delete** them. When a page is removed or renamed in `wiki/`, delete the old page in the GitHub wiki by hand.
