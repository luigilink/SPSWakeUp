# Release Process

This page documents how to ship a new version of SPSWakeUp. There are two release channels in the repository, each with its own version, tag and workflow.

| Channel | Tag | Workflow | Published | Version |
|---|---|---|---|---|
| Scripts | `vX.Y.Z` | `release-script.yml` | GitHub release (ZIP) and `SPSWakeUP` / `SPSWakeUp-pwsh` on the PowerShell Gallery | `ScriptVersion` in `build/build.psd1` |
| Module | `module-vX.Y.Z` | `release-module.yml` | GitHub release and `SPSWakeUp-Module` on the PowerShell Gallery | `ModuleVersion` in `src/SPSWakeUp.Common/SPSWakeUp.Common.psd1` |

## Versioning policy

SPSWakeUp follows [Semantic Versioning 2.0](https://semver.org/spec/v2.0.0.html). The scripts are on 5.x. The module starts at 1.0.0 as a preview.

| Bump | When |
|---|---|
| MAJOR (X.0.0) | Breaking change: a removed parameter or action, a dropped SharePoint version, a change in the layout of the scripts. |
| MINOR (X.Y.0) | New backward-compatible feature. |
| PATCH (X.Y.Z) | Bug fix or documentation-only change. |

## Release the scripts

### 1. Bump the version

The version is written **once**, as `ScriptVersion` in `build/build.psd1`. `build.ps1` writes it in both scripts (`.VERSION` in the `PSScriptInfo` block, `Version:` in the notes and `$spsWakeupVersion`).

### 2. Update `CHANGELOG.md`

Move the `[Unreleased]` block to a dated section for the version being released and keep an empty `[Unreleased]` heading on top.

### 3. Replace `RELEASE-NOTES.md`

`RELEASE-NOTES.md` is used **verbatim** as the body of the GitHub release. It holds only the section of the version being released.

### 4. Validate locally

```powershell
Invoke-Pester -Path .\tests
./build/build.ps1
Invoke-ScriptAnalyzer -Path .\dist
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

The `release-script.yml` workflow runs. It:

1. Checks that the tag matches `ScriptVersion` in `build/build.psd1`.
2. Builds the two scripts with `build.ps1` in `dist/`.
3. Builds the offline documentation from `wiki/` with pandoc (`README.html` and `docs/` in `dist/`) and checks its links.
4. Packages the content of `dist/` in `SPSWakeUp-vX.Y.Z.zip`.
5. Publishes a GitHub release with `RELEASE-NOTES.md` as the body, and attaches the ZIP and `LICENSE`.
6. Publishes `SPSWakeUP.ps1` and `SPSWakeUp-pwsh.ps1` to the PowerShell Gallery with `Publish-Script`.

### 7. Verify

- **Releases**: <https://github.com/luigilink/SPSWakeUp/releases>: the release has the expected body and ZIP.
- **Actions**: <https://github.com/luigilink/SPSWakeUp/actions>: `release-script.yml` and `pester.yml` are green.
- **PowerShell Gallery**: <https://www.powershellgallery.com/packages/SPSWakeUP>: both scripts show the new version.
- **Wiki**: <https://github.com/luigilink/SPSWakeUp/wiki>: `wiki.yml` synced the changes of `wiki/`.

## Release the module

The source module is `SPSWakeUp.Common`. It is published as `SPSWakeUp-Module`, because the scripts already use the other names on the gallery.

1. Set `ModuleVersion` (and `Prerelease` for a preview) in `src/SPSWakeUp.Common/SPSWakeUp.Common.psd1`.
2. Replace `RELEASE-NOTES-MODULE.md` with the section of the version being released.
3. Update `CHANGELOG.md`, commit on a release branch, open a pull request and merge to `main`.
4. Tag from `main`. The tag is `module-v` followed by `ModuleVersion`, then `-` and the `Prerelease` label if there is one.

```bash
git tag module-v1.0.0-preview
git push origin module-v1.0.0-preview
```

The `release-module.yml` workflow runs. It:

1. Checks that the tag matches the manifest.
2. Stages a copy of the module named `SPSWakeUp-Module` with `.github/scripts/stage-module.ps1` (folder, manifest and root module).
3. Publishes a GitHub release with `RELEASE-NOTES-MODULE.md` as the body, flagged as a pre-release when the manifest has a `Prerelease` label.
4. Publishes the module to the PowerShell Gallery with `Publish-Module`.

To test without publishing, run the workflow by hand from the **Actions** tab (**Run workflow**). It stages the module, validates the manifest and checks that the version is not on the gallery yet. `Publish-Module -WhatIf` is not used, because it fails while building the package.

The API key (`PSGALLERYKEY`) must be allowed to publish a new package ID: when it is scoped by pattern, the pattern must match `SPSWakeUp-Module`.

### Downloads

To decide later which channel to keep, compare the download counts of the two channels on the gallery pages: <https://www.powershellgallery.com/packages/SPSWakeUP> and <https://www.powershellgallery.com/packages/SPSWakeUp-Module>.

## Wiki

`wiki.yml` copies the files of `wiki/` to the GitHub wiki. It adds and updates pages, but it **does not delete** them. When a page is removed or renamed in `wiki/`, delete the old page in the GitHub wiki by hand.
