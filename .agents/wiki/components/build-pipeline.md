---
title: Build pipeline
category: component
tags: [devbox, melange, apko, ci, cosign, release]
date: 2026-12-25
---

# Build pipeline

Mirrors container-dropshipping's pipeline, for one image built from this
repo's own source.

## Toolchain

`devbox.json` + `devbox.lock` (nixpkgs): rustc/cargo/clippy/rustfmt 1.99,
gcc, protobuf (protoc), openbao, grpcurl, melange, apko, cosign, go-task,
bubblewrap, python3, jq. CI installs them with `.github/actions/setup-tools`.
See [[decisions/melange-apko-devbox]].

## Scripts (`hack/`, shared by Taskfile and CI)

| Script | Does |
|---|---|
| `cargo-check.sh` | `cargo fmt --check`, clippy `-D warnings`, `cargo test` with `NYCKELPIGA_REQUIRE_BAO=1` (a missing `bao` fails instead of skipping) |
| `build.sh` | native build: version check → export source → `cargo vendor --locked` → ephemeral melange key → melange build + test → `apko lock` + `lockfile.py merge` → `apko build --lockfile` → `notices.py`; `--from-packages` skips compilation and assembles both native artifacts |
| `test.sh` | Docker: exactly one image matching the native platform, uid 65532, OCI labels, `--version`, no `/bin/sh`, then a real run with a throwaway cert: `/healthz` 200, `/readyz` 503 (no OpenBao), grpcurl `Seal` for an unknown node → `PermissionDenied`, and an audit line |
| `publish.sh` | `apko publish` with the build lock; resolves the **index** digest into `out/digest` |
| `lock.sh` | remove `@local` package/repository lines from a temporary config → `apko lock` for both architectures → bind checksum to the original config → `apko.lock.json`; no compilation or emulation |
| `check-version.sh [tag]` | `melange.yaml` version = chart `version` = `appVersion` = `Cargo.toml` version (= tag) |
| `chart-test.sh` | Helm chart checks, see [[components/helm-chart]] |
| `chart-publish.sh` | package the chart with `image.digest` = `out/digest`, `helm push` to `oci://ghcr.io/backend-bunny/charts`, write `out/chart-digest` |
| `lockfile.py` | copied from container-dropshipping: strip/merge/diff |
| `notices.py` | union of crates linked into both binaries (`cargo tree` normal edges per musl target, since `cargo metadata` keeps unused optional edges such as webpki → ring; files from cargo metadata), deduplicated by package ID, with license + notice files → `out/notices.{json,md}` |
| `test_pipeline.py` | regressions for native lock subsets, missing ARM64 runtime packages, config checksums and ARM-only crate notices |

## melange (`melange.yaml`)

- Build environment: **Alpine v3.24** (rust 1.96, cargo-auditable, protoc,
  build-base), see [[decisions/static-musl-alpine-build]]. Test environment:
  Wolfi (binutils for `readelf`).
- Source = `--source-dir` with the exported tree plus `vendor/` and a
  `.cargo/config.toml` source replacement with `net.offline = true`. **The
  build is offline**, so a melange sandbox without network (local bwrap,
  air-gapped) works, and cargo verifies every crate against `Cargo.lock`.
- `RUSTFLAGS=-C target-feature=+crt-static`, `--target
  $(uname -m)-alpine-linux-musl` (so proc macros and build scripts stay
  dynamic). Built with `cargo auditable`, so scanners can read the crate list
  from the binary.
- `melange test` asserts `--version` and **no ELF interpreter** (static). It
  runs in Wolfi, which shows the binary needs nothing from Alpine.
- `CARGO_TARGET_DIR=/var/cache/melange/target` (persisted via `--cache-dir
  .cache/melange`).

## apko (`apko.yaml`)

`talos-nyckelpiga@local` + `ca-certificates-bundle` (pulls
`wolfi-baselayout`). Entrypoint `/usr/bin/talos-nyckelpiga`, run-as 65532,
OCI annotations, `archs: [x86_64, aarch64]` (OCI `linux/amd64`, `linux/arm64`).

### Lockfile

Same scheme as container-dropshipping
(`troubleshooting/apko-lockfile-local-packages.md` there): the committed lock
holds **Wolfi packages only**. The `@local` APK's control hash changes on
every commit, so `lockfile.py merge` adds it at build time and fails if
`apko.yaml` changed without a relock or the resolved Wolfi set drifted.

Native builds merge only their architecture's pinned entries; assembly
requires both architectures. `task lock` always resolves both, even when
`IMAGE_ARCHS` is set. The temporary runtime config omits `@local` because the
static APK has no runtime dependencies. If that changes, the build-time
merge rejects dependencies not present in the committed lock.

**No lock-refresh workflow (decided 2026-10-31).** The runtime lock is
`wolfi-baselayout` + `ca-certificates-bundle`: data only, no code that a
Wolfi CVE fix would change, and the binary is static. Images are published
only from release tags, so a refresh PR wouldn't ship anything by itself.
Merge a `task lock` PR before the release PR instead. Revisit if the image gains
code packages or publishes on merge.

## CI

`.github/workflows/ci.yml` (PRs and manual dispatch, `contents: read`):

- `conventional-commits` (PRs): `hack/check-commits.sh` on the PR title and
  every commit subject.
- `rust`: `hack/cargo-check.sh` (includes the OpenBao integration test).
- `chart`: `hack/chart-test.sh` and a package dry run.
- `image-native`: matrix on `ubuntu-26.04` (`x86_64`) and `ubuntu-26.04-arm`
  (`aarch64`), each with `IMAGE_ARCHS` set: build, license summary, native
  `hack/test.sh`, upload `packages/` with a one-day retention.
- `image`: download both package artifacts, focused pipeline regressions,
  `hack/build.sh --from-packages`, publish dry run. A failed native job
  prevents assembly and fails `ci-ok`.
- `ci-ok`: the single required check.

`.github/workflows/release-please.yml` (push to main): see Releasing below.

`.github/workflows/release.yml` (`workflow_call` from release-please, or
`workflow_dispatch` with an existing tag to retry): checks out the tag,
tag/version check, native build/test matrix with read-only permissions, then
assembly after both pass, Rust and chart checks. Only the publish job has
`packages: write`, `id-token: write` and
`attestations: write`: `hack/publish.sh` (`PUBLISH_VERSION=1` → tags
`X.Y.Z` + `sha-<short>`), `cosign sign` on the index digest, `cosign attest`
of both architecture SPDX SBOMs and the combined notices (`https://github.com/backend-bunny/talos-nyckelpiga/notices/v1`),
and `actions/attest-build-provenance`. Then the chart: `helm registry
login` with `GITHUB_TOKEN`, `hack/chart-publish.sh`, `cosign sign` on the
chart digest. Finally the image/chart digests and `cosign verify` commands
are appended to the GitHub Release notes (`contents: write`).

Caches (`setup-tools`): `~/.cargo/registry`, `~/.cargo/git`, `target`, and
`.cache` (melange APK cache + release target), keyed on `Cargo.lock`,
`melange.yaml`, `apko.lock.json`, `devbox.lock` and runner architecture, so
native target caches never cross architectures.

Local `task image:test` defaults to the host architecture. Both CI matrices
use native runners (standard ARM64 runners are free for public repositories,
see [GitHub's runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)).
Assembly verifies both package indexes and public keys are present, then
passes both keys to apko. Keys are generated with architecture-specific
basenames, which must match the names embedded in APK signatures; only their
public halves are uploaded. The chart continues to pin the shared index
digest, letting Kubernetes choose the native platform.

## Releasing

Automated with release-please, see [[decisions/release-please]].

1. Each push to `main` runs `release-please.yml`. It opens or updates the
   `chore: release X.Y.Z` PR (label `autorelease: pending`): version from the
   Conventional Commits since the last tag, `CHANGELOG.md`, and the bump in
   `Cargo.toml` + `Cargo.lock` (rust strategy) and in `melange.yaml` + the
   chart's `version`/`appVersion` (generic updater on the
   `# x-release-please-version` lines). It then dispatches `ci` on that
   branch, because a `GITHUB_TOKEN` push doesn't trigger `pull_request`, so
   `ci-ok` gates the merge.
2. Merging the PR makes the next `release-please.yml` run tag `vX.Y.Z` and
   create the GitHub Release, then call `release.yml` in the same run. A
   `GITHUB_TOKEN` tag push wouldn't trigger a tag workflow.
3. Optional before step 2: a `task lock` PR for newer Wolfi packages.

The chart golden files store `VERSION` in place of the chart version
(`hack/chart-test.sh` normalises it), so the release PR's bump needs no
regenerated goldens.

Retry a failed publish: run `release` by hand (`workflow_dispatch`) with
the existing tag. That re-pushes the `X.Y.Z` tags with a new digest, so only
do it if nothing was published, or bump with a `fix:` instead.

## Dependency update cooldown

`renovate.json` sets `minimumReleaseAge: "7 days"` globally to give
researchers and scanners time to detect malicious releases before adoption.
`internalChecksFilter: "strict"` defers update branches until the age check
passes. Existing grouping, approval rules and schedules remain unchanged.

`minimumReleaseAgeBehaviour: "timestamp-optional"` keeps updates eligible
when their datasource supplies no release timestamp; these updates receive
no age protection and Renovate reports a warning on the Dependency Dashboard.
`minimumReleaseAgePackageManagerSync: true` (experimental in Renovate) makes
Renovate pass the same seven days to `cargo update` as
`CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE`. This covers weekly lockfile
maintenance and transitive crates. Security updates get no age limit.

A full `cargo update`, which lockfile maintenance runs, re-resolves every
crate and **downgrades** locked versions younger than seven days (seen with
Cargo 1.100: `smallvec` 1.16.7 → 1.16.6). This can revert a security fix
merged in the past week, so check lockfile maintenance PRs for downgrades.

Cargo only checks publish age since 1.100, so `constraints.rust` is `"1.100"`.
It selects the toolchain Renovate runs, not the release compiler. Renovate
45.47.1 silently ignores the range form `>=1.100.0` here
(`lib/modules/versioning/rust-release-channel/index.ts`: `isValid` rejects it),
so keep it a release channel. A git dependency in `Cargo.lock` would not be
age-checked and would stop Renovate relying on Cargo for lockfile
maintenance (`lib/modules/manager/cargo/minimum-release-age.ts`).

The delay reduces risk; it does not detect malware. See
[Renovate's Minimum Release Age documentation](https://docs.renovatebot.com/key-concepts/minimum-release-age/).

## Gotchas

- Local `devbox install` needs the nix daemon socket. In a sandboxed agent
  session the user has to run it.
- The integration test's `bao server -dev` needs a writable `HOME` (it
  writes `~/.vault-token`); the test sets one.
- `hack/test.sh` needs Docker; sandboxed agent sessions usually can't reach
  the socket, but CI can.
- In the sandboxed agent session `.github/` is read-only: stage workflow
  changes elsewhere and have the maintainer move them.
- One-time repo settings: "Allow GitHub Actions to create and approve pull
  requests" (release-please PR), and OIDC (`id-token: write`) allowed for
  workflows.
- First chart publish: the GHCR package `charts/talos-nyckelpiga` is
  created by the release job and may need its visibility set to public by
  hand (as with the image package).
