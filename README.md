# Verft

> **L1 Minimal Nix/Linux Realization Framework & Unix Runtime Toolbelt** for the [`baugr`](https://github.com/LW-54/baugr) Promise Theory & Semantic Spacetime $\gamma(3,4)$ ecosystem.

**Verft** (*Nordic: Shipyard*) bridges pure, domain-agnostic [`baugr`](https://github.com/LW-54/baugr) specifications to real NixOS systems, standalone packages, development shells, and hardened Linux runtime mechanisms — with **zero prebuilt opinionated agents**, **zero IFD**, **zero `${self}`**, and **zero `unsafe` Rust**.

## System Context

```mermaid
flowchart LR
  baugr["L0: baugr (Lean 4 + Rust Promise Theory & ERG-L2)"]
  verft["L1: verft (realize.nix + Quint/TLC + Unix Runtime Tools)"]
  ivaldi["L2: ivaldi (Optional Reusable Agent Library)"]
  fleet["L3: Personal / Org Fleet"]

  baugr --> verft
  verft --> ivaldi
  ivaldi --> fleet
  verft -. "direct bare realization" .-> fleet
```

## Components

| Component | Path | Role |
| :--- | :--- | :--- |
| **Pure-Nix `ERG-L2` Realizer** | [`nix/realize.nix`](nix/realize.nix) | Multi-root recursive `S1` realizer (`builtins.fromTOML`, zero IFD) with exact pure-Nix `ERG-L2` desugaring verified bit-for-bit (`0`-byte diff) against `baugr`, plus `assertNonPiercingNixos` blocking `{ config, ... }:` backdoors across `Σ`. |
| **Formal Protocol Proofs (`F1`)** | [`quint/`](quint/) | Mechanism-faithful Quint/TLC proofs: positive safety + temporal liveness (`triadic_pull_tlc`, 97,141 states) AND mechanical **counterexample falsifications** of naive `userspace_drop` (`SIGKILL` leak) & `vaultwarden_only` (DR deadlock). |
| **`verft-pull`** | [`crates/verft-pull`](crates/verft-pull) | Minimal zero-eval host TUF pull daemon: Ed25519 multi-key verification, anti-downgrade `max_seen_epoch`, persisted `failed_epochs` & mid-switch crash recovery, `flock` lock, `--max-jobs 0` fetch, `α` survival probes, atomic rollback, Prometheus metrics. |
| **`verft-cap`** | [`crates/verft-cap`](crates/verft-cap) | Linux `unshare(CLONE_NEWUSER \| CLONE_NEWNS)` private RAM `tmpfs` + `PR_SET_PDEATHSIG(SIGKILL)` scoped `ssh-agent` ephemeral capability supervisor with DAG deduplication, posture/conflict checks, optional `baugr` Cedar gate, and secret-free audit JSON. |
| **`nixprof`** | [`crates/nixprof`](crates/nixprof) | Standalone Nix eval/build profiler with transparent `nix` PATH shim, SVG flamegraphs (`inferno`), Speedscope timelines, `cache-diff` invalidation matrix, and generic Prometheus telemetry. |
| **`verft`** | [`crates/verft-cli`](crates/verft-cli) | Optional thin `git`-style Unix dispatcher invoking `baugr`, `baugr-doc`, `verft-pull`, `verft-cap`, and `nixprof` via `execvp` with zero duplicated logic. |

## Quickstart

```sh
# Run the complete hermetic verification suite:
#   fmt + pedantic clippy + cargo test + Quint/TLC (safety, temporal liveness, falsifications)
#   + S1 bit-for-bit Rust == Nix ERG-L2 equivalence + non-piercing NixOS proof
nix flake check -L

# Inspect available tools via the thin dispatcher
nix run . -- tools --json

# Dry-run capability DAG planning
nix run .#verft-cap -- plan --cap-dir ./capabilities github-cli

# Sign & verify a TUF calibration manifest
nix run .#verft-pull -- keygen --secret-out /tmp/ci.sk --public-out /tmp/ci.pk
```

## Using `verft.lib.realize` in a Flake

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    baugr.url = "github:LW-54/baugr";
    verft.url = "github:LW-54/verft";
  };

  outputs = { verft, ... } @ inputs:
    verft.lib.realize {
      inherit inputs;
      roots = [ ./. ];
      fleetRoot = "fleet";
    };
}
```

## Formal Guarantees (`F1` Pillar)

- **Rust Quality**: `edition = "2024"`, `#![forbid(unsafe_code)]`, `clippy::pedantic = "deny"`, `unwrap_used`/`expect_used`/`indexing_slicing`/`arithmetic_side_effects`/`as_conversions` = `"deny"`, `cargo-deny`.
- **Quint / TLC (`nix flake check`)**: 6 deterministic `quint test` suites, 4 exhaustive TLC safety proofs, 1 exhaustive TLC temporal liveness proof (`eventuallyHealthyStabilization`), and 2 mandatory negative TLC counterexample falsifications (`capability_session_naive`, `lifecycle_recovery_naive`).
- **`S1` Equivalence (`0`-Byte Diff)**: Every agent's desugared Layer-0 AST (`baugr desugar`) and every superagent's resolved bindings (`baugr resolve`) are diffed bit-for-bit against pure-Nix `nix/realize.nix` across `baugr`'s `smart-grid`, `erg-l2-multi-instance`, `minimal-raw`, and `verft`'s synthetic realization suite.
