# Embedded EasyTier core

The optional `easytier` feature links the Rust core and protocol definitions
from [EasyTier 2.7.0](https://github.com/EasyTier/EasyTier/tree/2abb1676b475).
The files here remain under the upstream GNU LGPL v3 (see LICENSE).
This is the revision used by the EasyTier dependency in mihomo v1.19.36.

The rill import retains the core and proto crates in a separate, reduced
workspace. The core is built as a Rust library. Protocol generation uses
the Cargo-provided protoc binary. The WASM host, GUI, executable and other
workspace members are omitted. Two groups of internal helper methods are
compiled only with the features that use them (web-client and proxy-packet). rill supplies the socket and IP packet host
in crates/rill-proxy/src/easytier.

To relink with local changes, edit these sources and run
`cargo build --release -p rill-app --features easytier` from the rill root
with the repository toolchain and normal build prerequisites. Include the
other enabled features when reproducing a combined build. Distributors of
combined binaries must preserve the library notices and supply the source
and materials needed to modify and recombine the library under the LGPL.
