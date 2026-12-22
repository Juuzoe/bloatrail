# Packaging

Manifests for the package managers Bloatrail is distributed through. Every file
here is generated, because each one needs the checksum of an archive that only
exists once a release is built:

```bash
python packaging/update-manifests.py vX.Y.Z
```

That reads `SHA256SUMS` from the published release and rewrites all of them.
Run it after a release finishes, then commit the result.

## Releasing

Pushing a `vX.Y.Z` tag runs the release workflow. The release page shows the
`## X.Y.Z` section of `CHANGELOG.md`, then the install text from
`.github/release-body.md`, then GitHub's generated notes.

Before tagging, give the changelog section its `## X.Y.Z` heading and preview the
page text:

```bash
python .github/release-notes.py vX.Y.Z
```

The workflow stops before building if that section is missing or empty.

## Scoop (Windows)

Scoop installs straight from a URL, so the manifest works without a bucket:

```powershell
scoop install https://raw.githubusercontent.com/Juuzoe/bloatrail/main/packaging/scoop/bloatrail.json
```

To submit it to the community bucket, open a pull request against
[ScoopInstaller/Extras](https://github.com/ScoopInstaller/Extras) with
`bloatrail.json` in `bucket/`.

## Homebrew (macOS and Linux)

Homebrew no longer installs from a formula URL, so the formula is published
through the tap at [Juuzoe/homebrew-tap](https://github.com/Juuzoe/homebrew-tap):

```bash
brew install juuzoe/tap/bloatrail
```

After a release, copy the regenerated `bloatrail.rb` into the tap's `Formula/`
directory and push. The tap's workflow installs it on macOS and Linux and runs
its test block, so a stale checksum or a changed archive layout fails there
before anyone runs `brew install`.

homebrew-core has a notability requirement, so it comes after the project has
users, not before.

## AUR (Arch Linux)

`aur/PKGBUILD` builds `bloatrail-bin` from the published archives. Publishing
needs an AUR account and an SSH key registered with it:

```bash
git clone ssh://aur@aur.archlinux.org/bloatrail-bin.git
cp packaging/aur/PKGBUILD bloatrail-bin/
cd bloatrail-bin
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO && git commit -m "Update to X.Y.Z" && git push
```

## winget (Windows)

`winget/` holds the three manifests the community repository expects. Submitting
means opening a pull request against
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs), placing them
under `manifests/j/Juuzoe/Bloatrail/<version>/`, titled
`Update: Juuzoe.Bloatrail to X.Y.Z`. The first version, 0.4.0, was submitted in
[microsoft/winget-pkgs#472353](https://github.com/microsoft/winget-pkgs/pull/472353).
Validate first:

```powershell
winget validate --manifest packaging/winget
```

The manifests declare the schema version that winget-pkgs' pull request
template asks for, set by `WINGET_SCHEMA` in `update-manifests.py`. When the
template names a newer one, bump the constant and regenerate.

## crates.io

`cargo publish` runs from the release workflow when a `CARGO_REGISTRY_TOKEN`
secret exists. Create the token at <https://crates.io/settings/tokens> and add
it under Settings → Secrets and variables → Actions. Without it the step is
skipped and the GitHub release still completes.
