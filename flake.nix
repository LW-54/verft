{
  description = "Verft — Minimal Nix/Linux Realization Framework, Quint/TLC Protocol Proofs & Unix Runtime Tools";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    baugr = {
      url = "github:LW-54/baugr";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.crane.follows = "crane";
    };
  };

  outputs = {
    nixpkgs,
    crane,
    baugr,
    ...
  } @ inputs: let
    inherit (nixpkgs) lib;
    systems = ["x86_64-linux" "aarch64-linux"];
    forAllSystems = f:
      lib.genAttrs systems (system:
        f {
          inherit system;
          pkgs = import nixpkgs {inherit system;};
        });

    realizeFn = import ./nix/realize.nix;

    mkRust = pkgs: let
      craneLib = crane.mkLib pkgs;
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./.clippy.toml
          ./deny.toml
          ./crates
        ];
      };
      commonArgs = {
        pname = "verft-workspace";
        version = "0.1.0";
        inherit src;
        strictDeps = true;
      };
      cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      verft-pull = craneLib.buildPackage (commonArgs
        // {
          inherit cargoArtifacts;
          pname = "verft-pull";
          cargoExtraArgs = "-p verft-pull";
          doCheck = false;
          meta.mainProgram = "verft-pull";
        });
      verft-cap = craneLib.buildPackage (commonArgs
        // {
          inherit cargoArtifacts;
          pname = "verft-cap";
          cargoExtraArgs = "-p verft-cap";
          doCheck = false;
          meta.mainProgram = "verft-cap";
        });
      nixprof = craneLib.buildPackage (commonArgs
        // {
          inherit cargoArtifacts;
          pname = "nixprof";
          cargoExtraArgs = "-p nixprof";
          doCheck = false;
          meta.mainProgram = "nixprof";
        });
      verft-cli-raw = craneLib.buildPackage (commonArgs
        // {
          inherit cargoArtifacts;
          pname = "verft-cli";
          cargoExtraArgs = "-p verft-cli";
          doCheck = false;
          meta.mainProgram = "verft";
        });
      baugrPkgs = baugr.packages.${pkgs.stdenv.hostPlatform.system};
      verft = pkgs.symlinkJoin {
        name = "verft-0.1.0";
        paths = [verft-cli-raw];
        nativeBuildInputs = [pkgs.makeWrapper];
        postBuild = ''
          wrapProgram $out/bin/verft \
            --prefix PATH : ${lib.makeBinPath [
            baugrPkgs.baugr
            baugrPkgs.baugr-doc
            verft-pull
            verft-cap
            nixprof
          ]}
        '';
        meta.mainProgram = "verft";
      };
    in {
      inherit verft verft-pull verft-cap nixprof;
      clippy = craneLib.cargoClippy (commonArgs
        // {
          inherit cargoArtifacts;
          cargoClippyExtraArgs = "--workspace --all-targets -- --deny warnings";
        });
      test = craneLib.cargoTest (commonArgs // {inherit cargoArtifacts;});
      fmt = craneLib.cargoFmt {
        pname = "verft-workspace";
        version = "0.1.0";
        inherit src;
      };
      deny = craneLib.cargoDeny {
        pname = "verft-workspace";
        version = "0.1.0";
        inherit src;
        cargoDenyChecks = "licenses bans sources";
      };
    };

    # F1 Formal Pillar: Mechanism-faithful Quint/TLC positive safety + temporal liveness
    # AND mechanical negative counterexample falsifications!
    mkQuintCheck = pkgs: let
      src = lib.fileset.toSource {
        root = ./quint;
        fileset = lib.fileset.unions [
          ./quint/types.qnt
          ./quint/triadic_pull.qnt
          ./quint/capability_session.qnt
          ./quint/lifecycle_recovery.qnt
          ./quint/conditional_degradation.qnt
        ];
      };
    in
      pkgs.runCommand "verft-quint-verify" {nativeBuildInputs = [pkgs.quint];} ''
        export HOME=$TMPDIR
        cp -r ${src}/* .
        chmod -R u+w .

        # 1. All 6 deterministic executable scenario test suites
        quint test capability_session.qnt --main=capability_session
        quint test capability_session.qnt --main=capability_session_naive
        quint test lifecycle_recovery.qnt --main=lifecycle_recovery
        quint test lifecycle_recovery.qnt --main=lifecycle_recovery_naive
        quint test triadic_pull.qnt --main=triadic_pull
        quint test conditional_degradation.qnt

        # 2. Exhaustive positive TLC safety & temporal liveness proofs
        quint verify --backend=tlc --main=capability_session --invariant=allInvariants capability_session.qnt
        quint verify --backend=tlc --main=lifecycle_recovery --invariant=allInvariants lifecycle_recovery.qnt
        quint verify --backend=tlc --main=conditional_degradation --invariant=allInvariants conditional_degradation.qnt
        quint verify --backend=tlc --main=triadic_pull_tlc --invariant=allInvariants triadic_pull.qnt
        quint verify --backend=tlc --main=triadic_pull_tlc --temporal=eventuallyHealthyStabilization triadic_pull.qnt

        # 3. Non-vacuity proof: TLC MUST falsify naive mechanisms with concrete counterexamples!
        if quint verify --backend=tlc --main=capability_session_naive --invariant=invZeroResidueOnHost capability_session.qnt; then
          echo "ERROR: naive userspace_drop should have been FALSIFIED by TLC on SIGKILL!" >&2
          exit 1
        fi
        if quint verify --backend=tlc --main=lifecycle_recovery_naive --invariant=invNoDrDeadlock lifecycle_recovery.qnt; then
          echo "ERROR: naive vaultwarden_only DR should have been FALSIFIED by TLC!" >&2
          exit 1
        fi

        echo "VERFT_QUINT_SAFETY_LIVENESS_FALSIFICATION_OK" > $out
      '';

    # S1 Bit-for-Bit Rust (`baugr`) == Pure-Nix (`nix/realize.nix`) ERG-L2 Equivalence
    # + Non-Piercing NixOS Guard + Realization Proof!
    mkS1EquivCheck = system: pkgs: let
      baugrBin = "${baugr.packages.${system}.baugr}/bin/baugr";

      syntheticSrc = lib.fileset.toSource {
        root = ./tests/synthetic-realization;
        fileset = ./tests/synthetic-realization;
      };

      suites = {
        smart-grid = {
          rootPath = "${baugr}/examples/smart-grid";
          fleetRoot = "microgrid";
        };
        erg-l2-multi-instance = {
          rootPath = "${baugr}/fixtures/valid/erg-l2-multi-instance";
          fleetRoot = "root";
        };
        minimal-raw = {
          rootPath = "${baugr}/fixtures/valid/minimal-raw";
          fleetRoot = "system";
        };
        synthetic-realization = {
          rootPath = syntheticSrc;
          fleetRoot = "fleet";
        };
      };

      realizedSuites = lib.mapAttrs (_name: cfg:
        realizeFn {
          inherit inputs;
          roots = [cfg.rootPath];
          inherit (cfg) fleetRoot;
        })
      suites;

      synth = realizedSuites.synthetic-realization;

      # Mechanical non-piercing proofs (`assertNonPiercingNixos`)
      fnBlocked = !(builtins.tryEval (synth.assertNonPiercingNixos "rogue" {attributes = [];} ({config, ...}: {inherit config;}))).success;
      importsBlocked = !(builtins.tryEval (synth.assertNonPiercingNixos "rogue" {attributes = [];} {imports = [({config, ...}: {inherit config;})];})).success;
      foreignImportsAllowed = (builtins.tryEval (synth.assertNonPiercingNixos "wrapped" {attributes = ["foreign:nixos-module"];} {imports = [];})).success;
      attrAllowed = (builtins.tryEval (synth.assertNonPiercingNixos "clean" {attributes = [];} {networking.hostName = "ok";})).success;

      # Realization assertions on synthetic fixture (NixOS config, standalone package, devShell)
      synthHostNameOk = synth.nixosConfigurations.node-a.config.networking.hostName == "node-a";
      synthPkg = (synth.standalonePackages system).app-tool;
      synthDevShell = (synth.devShells system).synthetic;

      suiteChecksScript = lib.concatStringsSep "\n" (lib.mapAttrsToList (name: cfg: let
          r = realizedSuites.${name};
          desugaredFiles =
            lib.genAttrs r.allAgentIds
            (aid: pkgs.writeText "nix-desugar-${name}-${aid}.json" (builtins.toJSON r.desugaredAgents.${aid}));
          resolvedFiles =
            lib.genAttrs r.allSuperagentIds
            (sid: pkgs.writeText "nix-resolve-${name}-${sid}.json" (builtins.toJSON r.resolvedBindings.${sid}));
        in ''
          echo "=== S1 ERG-L2 Check: ${name} ==="
          ${baugrBin} --root ${cfg.rootPath} check
          ${lib.concatMapStringsSep "\n" (aid: ''
              ${baugrBin} --root ${cfg.rootPath} desugar --agent ${aid} | jq -S . > rust-desugar-${name}-${aid}.json
              jq -S . ${desugaredFiles.${aid}} > nix-desugar-${name}-${aid}.json
              diff -u rust-desugar-${name}-${aid}.json nix-desugar-${name}-${aid}.json
            '')
            r.allAgentIds}
          ${lib.concatMapStringsSep "\n" (sid: ''
              ${baugrBin} --root ${cfg.rootPath} resolve ${sid} | jq -S . > rust-resolve-${name}-${sid}.json
              jq -S . ${resolvedFiles.${sid}} > nix-resolve-${name}-${sid}.json
              diff -u rust-resolve-${name}-${sid}.json nix-resolve-${name}-${sid}.json
            '')
            r.allSuperagentIds}
        '')
        suites);
    in
      assert fnBlocked && importsBlocked && foreignImportsAllowed && attrAllowed && synthHostNameOk;
        pkgs.runCommand "verft-s1-erg-l2-equiv" {nativeBuildInputs = [pkgs.jq];} ''
          ${suiteChecksScript}
          out_banner=$(${synthPkg}/bin/synthetic-app-tool)
          echo "Standalone package output: $out_banner"
          test "$out_banner" = "verft-synthetic-ok:plain"
          test -n "${synthDevShell.drvPath}"
          echo "VERFT_S1_ERG_L2_DESUGAR_AND_RESOLVE_EQUIV_OK" > $out
        '';

    nixFilesSrc = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [
        ./flake.nix
        ./nix
        ./tests
      ];
    };
  in {
    lib = {
      realize = realizeFn;
      assertNonPiercingNixos = (realizeFn {inputs = {inherit nixpkgs;};}).assertNonPiercingNixos;
    };

    packages = forAllSystems ({pkgs, ...}: let
      rust = mkRust pkgs;
    in {
      default = rust.verft;
      inherit (rust) verft verft-pull verft-cap nixprof;
    });

    checks = forAllSystems ({
      system,
      pkgs,
    }: let
      rust = mkRust pkgs;
    in {
      fmt = rust.fmt;
      clippy = rust.clippy;
      test = rust.test;
      deny = rust.deny;
      quint-verify = mkQuintCheck pkgs;
      s1-erg-l2-equiv = mkS1EquivCheck system pkgs;

      nix-fmt = pkgs.runCommand "verft-nix-fmt" {nativeBuildInputs = [pkgs.alejandra];} ''
        alejandra --check ${nixFilesSrc}
        echo "ALEJANDRA_OK" > $out
      '';

      verft-dispatch-smoke = pkgs.runCommand "verft-dispatch-smoke" {nativeBuildInputs = [pkgs.jq];} ''
        ${rust.verft}/bin/verft tools --json | jq -e '.tools.baugr != null and .tools["baugr-doc"] != null and .tools["verft-pull"] != null and .tools["verft-cap"] != null and .tools.nixprof != null'
        ${rust.verft}/bin/verft check --root ${baugr}/examples/smart-grid
        ${rust.verft}/bin/verft pull keygen --secret-out $TMPDIR/ci.sk --public-out $TMPDIR/ci.pk --json | jq -e '.publicKeyHex | length == 64'
        echo "VERFT_DISPATCH_SMOKE_OK" > $out
      '';
    });

    devShells = forAllSystems ({
      system,
      pkgs,
    }: {
      default = pkgs.mkShell {
        packages = [
          pkgs.rustc
          pkgs.cargo
          pkgs.rustfmt
          pkgs.clippy
          pkgs.cargo-deny
          pkgs.just
          pkgs.alejandra
          pkgs.jq
          baugr.packages.${system}.baugr
          baugr.packages.${system}.baugr-doc
        ];
      };
      formal = pkgs.mkShell {
        packages = [
          pkgs.quint
          pkgs.rustc
          pkgs.cargo
          pkgs.just
          baugr.packages.${system}.baugr
        ];
      };
    });

    formatter = forAllSystems ({pkgs, ...}: pkgs.alejandra);
  };
}
