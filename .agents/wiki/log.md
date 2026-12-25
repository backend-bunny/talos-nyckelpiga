# Wiki Log

Newest first. Format: `## [YYYY-MM-DD] <kind> | <subject>`.

## [2026-12-25] change | Renovate minimum release age

- Added a global seven-day cooldown with strict internal checks to defer
  update branches while releases are too young.
- Kept timestamp-less updates eligible to preserve existing automation.
- Enabled `minimumReleaseAgePackageManagerSync` with a Rust `1.100`
  constraint, so Cargo applies the same cooldown to lockfile maintenance and
  transitive crates.

## [2026-12-19] change | rustls provider: ring → aws-lc-rs (post-quantum)

- rustls 0.23.48 deprecated the ring provider (no post-quantum), which failed
  the Renovate crate bump under clippy `-D warnings`. Rather than allow the
  deprecation, switched rustls, tokio-rustls, rcgen and tonic (tests) to
  aws-lc-rs, which offers `X25519MLKEM768`; the maintainer approved the new
  crate. Seal carries the plaintext disk key, so this protects recorded
  handshakes against harvest-now-decrypt-later.
- cmake is not needed: aws-lc-sys builds with `cc` on supported Linux
  targets. Verified in the static musl melange build + Docker smoke test.
- `hack/notices.py` now uses `cargo tree` to pick linked crates (metadata
  still listed ring). Added `provider_offers_post_quantum_key_exchange`.

## [2026-12-19] add | native ARM64 images

- CI and releases build and smoke-test x86_64 and aarch64 on native GitHub
  runners, then assemble their tested APKs into one amd64/arm64 index.
  Publishing permissions remain confined to the release publish job.
- Pass both architecture-named ephemeral public keys to apko, attest both
  SPDX SBOMs, and union architecture-specific crate notices. Private keys
  are deleted before any artifact upload; caches are architecture-scoped.
- Regenerated the Wolfi-only lock for both platforms (CA bundle now
  `20261118-r0`). `task lock` needs no foreign execution; native builds use
  their subset of the shared lock and assembly requires both package sets.
- Added lock/notices regressions and explicit native-platform smoke checks;
  documented local native builds and multi-platform assembly.

## [2026-11-06] add | hot-reload the OpenBao CA bundle

- The selected CA bundle now uses the existing content poller and reload
  interval. Reopening its path handles kubelet's `..data` symlink swaps; the
  chart already mounts the CA directory with `items`, without `subPath`.
- Parse every PEM certificate and build the new HTTP client before swapping.
  Invalid updates retain previous trust, log/count errors and retry each tick.
  Multiple roots support old+new overlap. HTTP does not read/watch CA files.
- Replace the connection pool and TLS session cache along with the roots so
  new requests cannot use a connection authenticated by a removed root.
  In-flight requests can finish; token/renewal state is retained.
- Added `nyckelpiga_openbao_ca_reloads_total{result}` and HTTPS regressions for
  symlink replacement, overlap, old-root removal, invalid update recovery,
  token preservation, redirect refusal and log safety. Documented propagation
  delays and the staged root-rotation procedure.

## [2026-11-06] fix | security audit: redirects, resource limits, secret cleanup

- Kept plain HTTP support at the maintainer's request, with a prominent
  security warning that omits the configured URL. Disabled redirects for
  OpenBao authentication, renewal and transit; a 3xx returns `UNAVAILABLE`.
- Bounded gRPC connections and handshakes, added preface/idle/lifetime
  deadlines, capped protobuf/header sizes and per-connection/global request
  concurrency. Health/metrics have their own connection budget and deadlines.
- Request data and base64 plaintext now wipe on drop, including cancellation.
  Borrowed login/transit request structs avoid unwiped JWT/JSON string copies.
- Added redirect, admission/deadline, shutdown, cancellation and oversized
  message regressions; extended the TRACE log check to the OpenBao token.
  Added tokio's test-util feature only for deterministic deadline tests.
- Clarified custom OpenBao CA support: the bundle replaces system roots and
  currently requires a process restart after changes.

## [2026-11-01] fix | listen dual-stack (IPv4 + IPv6)

- The maintainer found the server only listened on IPv4: the defaults (and
  the chart's rendered config) were `0.0.0.0`.
- Defaults are now `[::]`, bound with socket2 (maintainer approved the
  direct dependency; it was already in the tree via tokio) with
  `IPV6_V6ONLY=false`; IPv4 fallback when the kernel has no IPv6; IPv4-mapped
  peers canonicalised in the audit log. Chart renders `[::]`.
- Chart: `service.ipFamilyPolicy`/`ipFamilies`, since without them the
  Service is SingleStack in the cluster's primary family, so IPv6 clients
  couldn't reach it even with a dual-stack listener.

## [2026-11-01] add | chart: LoadBalancer/NodePort Service, surge rollouts

- `service.type` (ClusterIP/LoadBalancer/NodePort) with annotations,
  `externalTrafficPolicy`, `nodePort`, LB class and source ranges: a way to
  run without hostPort or a gateway, under Pod Security `restricted`.
- Health/metrics split into `<fullname>-metrics` (ClusterIP); the
  ServiceMonitor selects it by `component: metrics`.
- Rolling update computed: surge (1/0) unless hostPort or hard
  anti-affinity (0/1); `rollingUpdate` overrides; surge with hostPort fails.
- `hack/chart-test.sh`: `loadbalancer` value set, a no-host-access assertion
  for hostPort-free sets, 5 more invalid cases.
- v0.1.0 was released and verified (signatures, SBOM and notices
  attestations, anonymous chart pull).
- Sandbox note: `git switch -c <b> origin/main` creates the branch but fails
  writing upstream tracking to `.git/config`; use `--no-track`.

## [2026-10-31] change | automated releases with release-please

- Maintainer chose a release-please PR over fully automatic releases or a
  local prepare script. `release-please.yml` maintains the release PR and,
  on merge, calls `release.yml` (now `workflow_call` + `workflow_dispatch`,
  no tag-push trigger) in the same run.
- Version markers (`# x-release-please-version`) in `melange.yaml` and
  `Chart.yaml`, so the YAML comments survive (release-please's yaml updater
  re-serialises files). Manifest starts at 0.0.0, so the first release PR
  proposes 0.1.0.
- Chart golden files hold `VERSION`; release bumps no longer touch them.
- `hack/check-commits.sh` + a `conventional-commits` CI job.
- First PR (initial server) was squash-merged as #1.

## [2026-10-31] add | Helm chart

- `charts/talos-nyckelpiga`: Deployment (hostPort, control planes, hard
  anti-affinity, maxSurge 0), config ConfigMap (checksum roll) + allowlist
  ConfigMap (hot reload, no roll), existing TLS Secret, projected SA token,
  optional OpenBao CA, Service, optional TLSRoute (passthrough),
  ServiceMonitor, NetworkPolicy, PDB, values schema. The brief listed "no
  Helm chart" as a non-goal; the maintainer asked for one.
- Server: `--check-config` validates config + allowlist without TLS or
  OpenBao; used by `hack/chart-test.sh` on every rendered config.
- Chart tests: lint, kubeconform (Kubernetes 1.37 + Gateway API v1.7
  TLSRoute v1 + ServiceMonitor schemas, pinned), golden files, invalid
  values. Release publishes the chart to GHCR (OCI) pinned to the image
  digest and signs it.
- Workflows under `.github/` can't be written from the sandboxed agent
  session; changes were staged in `ci-staging/` and moved by the maintainer.

## [2026-10-31] add | initial server, image pipeline, wiki

- Server: tonic `sidero.kms` Seal/Unseal → OpenBao transit encrypt/decrypt,
  one key per node, UUID as AAD, allowlist before OpenBao (hot reload), TLS
  cert reload via resolver, Kubernetes/token auth with renewal and 403
  re-login, JSON audit log, `/healthz` `/readyz` `/metrics`.
- Verified Talos v1.14.5 behaviour from source (32-byte key; lockToState is
  local; ALPN h2 enforced; unseal retried every 30 s, codes ignored; SMBIOS
  UUID lowercase). See [[components/talos-kms-client]].
- Verified OpenBao v2.7.2: AAD works on AEAD keys without `derived`; deleted
  key → 400 "encryption key not found"; sealed → 503; `update`-only policy
  can't auto-create keys.
- Upstream `kms.proto` has no license header: vendored unchanged with an
  added MPL-2.0 header (brief assumed one existed).
- Static musl: Wolfi has no musl Rust, and static glibc would pull in LGPL,
  so melange builds in Alpine v3.24 (maintainer's suggestion); runtime stays
  Wolfi. Crates vendored on the host; the melange build is offline.
- No lock-refresh workflow: the runtime lock is baselayout + CA bundle only,
  and publishing is tag-only.
