# Verft — thin zero-logic developer shortcuts (all real logic lives in `verft-*`, `cargo`, `quint`, and `nix`)

default:
    @just --list

# Fast Rust format, pedantic clippy, and unit/integration test suite
test:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- --deny warnings
    cargo test --workspace

# Run Quint scenario tests + exhaustive TLC safety, temporal liveness & negative falsifications
quint:
    nix build --no-link -L .#checks.x86_64-linux.quint-verify

# Verify bit-for-bit S1 Rust (baugr) == Pure-Nix (realize.nix) ERG-L2 equivalence
equiv:
    nix build --no-link -L .#checks.x86_64-linux.s1-erg-l2-equiv

# Run full hermetic Nix flake verification suite
check:
    nix flake check -L

# Format Rust and Nix sources
fmt:
    cargo fmt --all
    alejandra flake.nix nix/ tests/
