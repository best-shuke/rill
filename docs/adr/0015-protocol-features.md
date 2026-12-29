# ADR 0015. Optional protocol runtimes

## Context

The default desktop build uses BoringSSL for the shared TLS transport and
quiche for QUIC. Some protocol engines require their own transport or
cryptographic provider. The mobile and router packages have distinct size
and socket-routing requirements.

## Decision

Keep the `full` and `minimal` TLS architecture. Gate the additional engines
individually and provide `rill-app/mihomo-protocols` for interoperability
testing. This build includes `full`, both optional named listeners and the
optional outbounds in the [protocol matrix](../mihomo-protocols.md).
Do not use this bundle as a release profile. Keep normal authentication
checks and session cleanup in each adapter. Test peers run separately.

* ShadowQUIC uses quinn-jls and its rustls provider for the JLS handshake.
  SSH uses russh with ring and RSA support. WireGuard uses boringtun.
  Their crypto dependencies are confined to the corresponding features.
* WireGuard, OpenVPN, CONNECT-IP, EasyTier and ZeroTier share a private
  tokio-smoltcp IP stack. They do not install a host TUN device. Outer
  sockets use rill-common's socket helpers. Client streams retain the
  session, while session reset detaches it from future callers.
* EasyTier uses a reduced LGPL v3 source workspace, including the
  OS-independent Rust core and protobuf definitions. See
  [the library notes](../../vendor/easytier/README.md) for rebuild details.
* The experimental Tailscale crate brings rustls and AWS-LC. Its runtime
  owns sockets. Refuse operation with an active physical-interface override
  or Android socket protector until the runtime can use those hooks.
  The repository patches ts_runtime and ts_dataplane 0.8.1 to avoid
  sending redundant relay-map updates and to tolerate transport shutdown.
  The control actor waits for the initial address assignment before
  handing out the node address. Relay discovery sends directly to the
  data plane so a closed mailbox cannot terminate the actor registry.
  Cargo patches are workspace-local. Embedders using a separate workspace
  must carry these patches in their own root manifest.
* External peers used in interoperability tests are development tools only.
  The Tailscale fixture builds in a disposable workspace with one temporary
  test CA, preserving certificate verification.

## Consequences

The optional bundle increases build time, binary size and audit scope.
EasyTier needs Rust 1.95 or later. Use the repository toolchain for the
combined build. The upstream Tailscale library explicitly warns against
production use. Keep it opt-in even when local interop tests pass.
Compare throughput under the same build features, platform and workload.
Protocol registration and loopback test results give no assurance of
support for untested wire variants, route changes or external providers.
