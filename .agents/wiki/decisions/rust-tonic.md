---
title: Rust with tonic/prost
category: decision
tags: [rust, grpc, tonic]
date: 2026-10-31
---

# Rust with tonic/prost

## Context

A small, security-sensitive network service holding plaintext keys in
memory for one request at a time, shipped as a minimal image.

## Decision

Rust, `tonic` 0.14 + `prost` (codegen with `tonic-prost-build`, protoc from
devbox / the build environment), tokio, rustls with the **aws-lc-rs**
provider everywhere (reqwest, server TLS). It prefers the hybrid
`X25519MLKEM768` key exchange, and `tls::tests::provider_offers_post_quantum_key_exchange`
keeps it that way.

### Why aws-lc-rs and not ring (2026-12-19)

Talos sends the plaintext 32-byte disk key in `Seal`, so a recorded TLS
session must not be decryptable by a future quantum computer. rustls 0.23.48
deprecated `crypto::ring::default_provider` because ring has no post-quantum
algorithms (rustls release notes, 0.23.48). We first chose ring to avoid
aws-lc-rs's cmake/C toolchain; that cost turned out not to exist here:
aws-lc-sys 0.47 builds with the `cc` crate on supported Linux targets
(`builder/main.rs` `get_builder`: cmake only for FIPS, no-asm, sanitizers or
when `cc` can't be used), so the existing gcc in the Alpine `build-base` and
the devbox is enough and **cmake is not needed**. Verified with the static
musl melange build (x86_64) and the devbox glibc build; aarch64 is built by
the native CI job. ring is no longer linked (0 `ring_core` symbols). The
crate is `aws-lc-rs` with `aws-lc-sys`, approved by the maintainer on
2026-12-19; tests' `rcgen` and `tonic` use their aws-lc features too.

## Why

- Memory safety, `zeroize` for owned secrets, and a single static binary
  (no runtime) for a distroless image.
- tonic accepts a custom incoming stream (`serve_with_incoming_shutdown`),
  so we own the TLS acceptor and can reload certificates
  ([[decisions/tls-reload]]).
- A Go server could reuse Talos's own stubs, but the brief chose Rust, and
  the protocol is two unary RPCs.

## Approved crates

tonic, tonic-prost, prost, tokio, rustls, tokio-rustls, reqwest, serde,
serde_json, toml, uuid, base64, arc-swap, tokio-stream, zeroize, thiserror,
anyhow, clap, tracing, tracing-subscriber, axum (already a tonic
dependency), prometheus; dev: rcgen, tempfile. Ask before adding others.
