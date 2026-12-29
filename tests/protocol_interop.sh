#!/usr/bin/env bash
# Local peers only. Build rill with --features mihomo-protocols first.
set -euo pipefail
cd "$(dirname "$0")/.."
rill=${RILL_BIN:-target/release/rill}
mihomo=${MIHOMO_BIN:-mihomo}
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT

python3 -Bu tests/basic_interop.py --rill "$rill" --mihomo "$mihomo" --gost "${GOST_BIN:-gost}"
for suite in named_inbound rematch ssr realm quic segmented; do
    python3 -Bu "tests/${suite}_interop.py" --rill "$rill" --mihomo "$mihomo"
done
python3 -Bu tests/quic_interop.py --rill "$rill" --mihomo "$mihomo" --case shadowquic shadowquic-stream
for suite in hysteria wireguard; do
    python3 -Bu "tests/${suite}_interop.py" --rill "$rill" --sing-box "${SINGBOX_BIN:-sing-box}"
done
for suite in ssh masque; do
    python3 -Bu "tests/${suite}_interop.py" --rill "$rill"
done
python3 -Bu tests/openvpn_interop.py --binary "$rill"
python3 -Bu tests/openvpn_interop.py --binary "$mihomo"
(
    cd crates/rill-proxy/tests/support/zerotier-server
    go build -mod=readonly -o "$temporary/zerotier-server" .
)
python3 -Bu tests/zerotier_interop.py --rill "$rill" --peer "$temporary/zerotier-server"
cargo test --locked -p rill-proxy --no-default-features --features easytier --lib encrypted_loopback_mesh
python3 -Bu tests/tailscale_interop.py
