/**
Verft — Minimal Pure-Nix Multi-Root Recursive Auto-Discovering `S1` Realizer (`ERG-L2`).

Zero prebuilt opinionated agents, zero IFD, zero `${self}`, zero hardcoded host/package/devShell
lists, zero interior piercing across superagent boundaries `Σ`, and zero artificial composability
barriers across folders or repositories.

Implements the exact pure total `ERG-L2` schema desugaring of `baugr-core::schema::desugar_agent`
and the recursive non-piercing binder of `baugr-core::fleet::resolve_target_bindings`, verified
bit-for-bit (`0`-byte diff) against `baugr` in `nix flake check`.

# Inputs

`inputs`
: Flake inputs attribute set (must provide `nixpkgs`).

`roots`
: Optional list of root directories containing `schemas/`, `agents/`, and/or `profiles/`
  (mirrors repeatable `baugr --root <dir>` overlays).

`agentRoots`
: Optional explicit list of agent directories (defaults to `map (r: r + "/agents") roots`).

`profileRoots`
: Optional explicit list of profile directories (defaults to `map (r: r + "/profiles") roots`).

`schemaRoots`
: Optional explicit list of schema directories (defaults to `map (r: r + "/schemas") roots`).

`fleetRoot`
: Optional top-level superagent ID whose children with `target:os` offers are realized into
  `nixosConfigurations` (defaults to `"fleet"`).

# Type

```
realize :: {
  inputs :: AttrSet,
  roots ? [Path],
  agentRoots ? [Path],
  profileRoots ? [Path],
  schemaRoots ? [Path],
  fleetRoot ? String,
} -> {
  assertNonPiercingNixos :: String -> AttrSet -> AttrSet -> AttrSet,
  schemaCatalog :: AttrSet,
  allAgentIds :: [String],
  allSuperagentIds :: [String],
  desugaredAgents :: AttrSet,
  resolvedBindings :: AttrSet,
  nixosConfigurations :: AttrSet,
  standalonePackages :: String -> AttrSet,
  devShells :: String -> AttrSet,
}
```

# Examples
:::{.example}
## Realizing a multi-root fleet overlay
```nix
realized = verft.lib.realize {
  inherit inputs;
  roots = [ ivaldi.outPath ./. ];
  fleetRoot = "fleet";
};
```
:::
*/
{
  inputs,
  roots ? [],
  agentRoots ? map (r: r + "/agents") roots,
  profileRoots ? map (r: r + "/profiles") roots,
  schemaRoots ? map (r: r + "/schemas") roots,
  fleetRoot ? "fleet",
}: let
  inherit (inputs.nixpkgs) lib;

  readToml = path: builtins.fromTOML (builtins.readFile path);

  # =========================================================================
  # Pass 1: Recursive `schemas/*.toml` discovery & overlay merge (`ERG-L2`)
  # =========================================================================
  discoverTomlPathsInDir = dir:
    if !(builtins.pathExists dir)
    then []
    else let
      entries = builtins.readDir dir;
      names = lib.sort builtins.lessThan (builtins.attrNames entries);
    in
      lib.concatMap (name: let
        entryType = entries.${name};
        sub = dir + "/${name}";
      in
        if entryType == "directory"
        then discoverTomlPathsInDir sub
        else if entryType == "regular" && lib.hasSuffix ".toml" name
        then [sub]
        else [])
      names;

  mergeSchemaCatalog = acc: part: {
    strict = (acc.strict or false) || (part.strict or false);
    promises = (acc.promises or {}) // (part.promises or {});
  };

  schemaCatalog =
    lib.foldl' (
      acc: rootDir:
        lib.foldl' (inner: file: mergeSchemaCatalog inner (readToml file)) acc (discoverTomlPathsInDir rootDir)
    ) {
      strict = false;
      promises = {};
    }
    schemaRoots;

  # =========================================================================
  # Pure Total `ERG-L2` Desugaring (1:1 with `baugr-core/src/schema.rs`)
  # =========================================================================
  reservedMetaFields = [
    "key"
    "strength"
    "cardinality"
    "mandatory"
    "amount"
    "priority"
    "stratum"
    "tags"
    "selector"
    "soft"
    "default"
    "payload"
  ];

  # Deduplicate tags preserving exact first-seen order (mirrors Rust `BTreeSet` + `Vec` in `merge_tags`)
  mergeTags = base: extra:
    (lib.foldl' (acc: t:
      if builtins.hasAttr t acc.seen
      then acc
      else {
        seen = acc.seen // {${t} = true;};
        out = acc.out ++ [t];
      }) {
      seen = {};
      out = [];
    } (base ++ extra))
    .out;

  desugarSelector = sel:
    if sel == null
    then {kind = "any";}
    else if builtins.isString sel
    then
      if sel == "*"
      then {kind = "any";}
      else {
        kind = "atom";
        tag = sel;
      }
    else if builtins.isAttrs sel
    then let
      k = sel.kind or (throw "verft: structured selector missing `kind` field");
    in
      if k == "any"
      then {kind = "any";}
      else if k == "none"
      then {kind = "none";}
      else if k == "atom"
      then {
        kind = "atom";
        inherit (sel) tag;
      }
      else if k == "compl"
      then {
        kind = "compl";
        inner = desugarSelector sel.inner;
      }
      else if k == "inter" || k == "union" || k == "diff"
      then {
        kind = k;
        left = desugarSelector sel.left;
        right = desugarSelector sel.right;
      }
      else throw "verft: unknown selector kind '${k}'"
    else throw "verft: invalid selector value (expected string or table, got ${builtins.typeOf sel})";

  resolveDefaultKey = ptype: explicitKey: payload: schema:
    if explicitKey != null
    then explicitKey
    else if
      schema
      != null
      && (schema.key_from_payload or null) != null
      && builtins.hasAttr schema.key_from_payload payload
      && builtins.isString payload.${schema.key_from_payload}
    then payload.${schema.key_from_payload}
    else ptype;

  desugarRawPromise = raw: let
    inherit (raw) ptype polarity;
    schema = schemaCatalog.promises.${ptype} or null;
    cardinality =
      if (raw.cardinality or null) != null
      then raw.cardinality
      else if schema != null && (schema.cardinality or null) != null
      then schema.cardinality
      else "exclusive";
    mandatory =
      if (raw.mandatory or null) != null
      then raw.mandatory
      else if schema != null
      then
        if polarity == "offer"
        then schema.default_offer_mandatory or true
        else schema.default_use_mandatory or true
      else true;
    strength =
      if (raw.strength or null) != null
      then raw.strength
      else if schema != null && (schema.default_strength or null) != null
      then schema.default_strength
      else "hard";
    priority =
      if (raw.priority or null) != null
      then raw.priority
      else if schema != null && (schema.default_priority or null) != null
      then schema.default_priority
      else 1;
    stratum =
      if (raw.stratum or null) != null
      then raw.stratum
      else if schema != null && (schema.default_stratum or null) != null
      then schema.default_stratum
      else 0;
    rawTags = raw.tags or [];
    tags =
      if polarity == "offer" && schema != null
      then mergeTags (schema.default_tags or []) rawTags
      else rawTags;
    payload = raw.payload or {};
    key = resolveDefaultKey ptype (raw.key or null) payload schema;
    selector = desugarSelector (raw.selector or null);
    amount = raw.amount or 0;
    soft = raw.soft or null;
    default = raw.default or null;
  in {
    inherit
      ptype
      key
      polarity
      strength
      cardinality
      mandatory
      amount
      priority
      stratum
      tags
      selector
      soft
      default
      payload
      ;
  };

  desugarShorthandObject = agentId: ptype: mapKey: polarity: obj: let
    inlinePayload = builtins.removeAttrs obj reservedMetaFields;
    hasExplicitPayload = builtins.hasAttr "payload" obj;
    explicitPayload =
      if hasExplicitPayload
      then
        if builtins.isAttrs obj.payload
        then obj.payload
        else throw "verft: agent '${agentId}' invalid `payload` on '${ptype}' (expected table)"
      else {};
    collisions = builtins.filter (pk: builtins.hasAttr pk inlinePayload) (builtins.attrNames explicitPayload);
    payload =
      if collisions != []
      then throw "verft: agent '${agentId}' duplicate payload field '${builtins.head collisions}' on '${ptype}' (both inline and in `payload`)"
      else inlinePayload // explicitPayload;
    explicitKey =
      if builtins.hasAttr "key" obj
      then obj.key
      else mapKey;
  in
    desugarRawPromise ({
        inherit ptype polarity payload;
        key = explicitKey;
      }
      // (lib.optionalAttrs (builtins.hasAttr "strength" obj) {inherit (obj) strength;})
      // (lib.optionalAttrs (builtins.hasAttr "cardinality" obj) {inherit (obj) cardinality;})
      // (lib.optionalAttrs (builtins.hasAttr "mandatory" obj) {inherit (obj) mandatory;})
      // (lib.optionalAttrs (builtins.hasAttr "amount" obj) {inherit (obj) amount;})
      // (lib.optionalAttrs (builtins.hasAttr "priority" obj) {inherit (obj) priority;})
      // (lib.optionalAttrs (builtins.hasAttr "stratum" obj) {inherit (obj) stratum;})
      // (lib.optionalAttrs (builtins.hasAttr "tags" obj) {inherit (obj) tags;})
      // (lib.optionalAttrs (builtins.hasAttr "selector" obj) {inherit (obj) selector;})
      // (lib.optionalAttrs (builtins.hasAttr "soft" obj) {inherit (obj) soft;})
      // (lib.optionalAttrs (builtins.hasAttr "default" obj) {inherit (obj) default;}));

  desugarShorthandEntry = agentId: ptype: mapKey: polarity: entry: let
    schema = schemaCatalog.promises.${ptype} or null;
    defaultCard =
      if schema != null && (schema.cardinality or null) != null
      then schema.cardinality
      else "exclusive";
  in
    if builtins.isBool entry
    then
      if entry
      then
        desugarRawPromise {
          inherit ptype polarity;
          key = mapKey;
        }
      else throw "verft: agent '${agentId}' invalid shorthand entry for '${ptype}': boolean `false` is disallowed; omit the promise or use `{ mandatory = false }`"
    else if builtins.isInt entry && defaultCard == "budgeted"
    then
      if entry < 0
      then throw "verft: agent '${agentId}' invalid shorthand entry for '${ptype}': budgeted numeric shorthand must be a non-negative integer"
      else
        desugarRawPromise {
          inherit ptype polarity;
          key = mapKey;
          cardinality = "budgeted";
          amount = entry;
        }
    else if builtins.isAttrs entry
    then desugarShorthandObject agentId ptype mapKey polarity entry
    else throw "verft: agent '${agentId}' invalid shorthand entry for '${ptype}': expected `true`, a table, or an integer (for budgeted promises), found ${builtins.typeOf entry}";

  desugarShorthandMap = agentId: tbl: polarity: let
    ptypes = lib.sort builtins.lessThan (builtins.attrNames tbl);
  in
    lib.concatMap (ptype: let
      val = tbl.${ptype};
      schema = schemaCatalog.promises.${ptype} or null;
      isKeyed = schema != null && (schema.keyed or false);
    in
      if isKeyed
      then
        if !(builtins.isAttrs val)
        then throw "verft: agent '${agentId}' promise '${ptype}' is schema-declared `keyed = true` and requires a `<key> = { ... }` map"
        else let
          keys = lib.sort builtins.lessThan (builtins.attrNames val);
        in
          map (k: desugarShorthandEntry agentId ptype k polarity val.${k}) keys
      else [(desugarShorthandEntry agentId ptype null polarity val)])
    ptypes;

  desugarChildRef = agentId: ch:
    if builtins.isString ch
    then {
      agent = ch;
      instance = null;
      promises = [];
    }
    else if builtins.isAttrs ch
    then {
      inherit (ch) agent;
      instance = ch.instance or null;
      promises =
        (map desugarRawPromise (ch.promises or []))
        ++ (desugarShorthandMap agentId (ch.offer or {}) "offer")
        ++ (desugarShorthandMap agentId (ch.use or {}) "use");
    }
    else throw "verft: agent '${agentId}' invalid `contains` entry (expected string or table)";

  desugarAgent = raw: let
    agentId = raw.id;
    internalSection = raw.internal or {};
  in {
    id = agentId;
    description = raw.description or "";
    attributes = raw.attributes or [];
    profiles = raw.profiles or [];
    contains = map (desugarChildRef agentId) (raw.contains or []);
    internal_promises =
      (map desugarRawPromise (raw.internal_promises or []))
      ++ (desugarShorthandMap agentId (internalSection.offer or {}) "offer")
      ++ (desugarShorthandMap agentId (internalSection.use or {}) "use");
    promises =
      (map desugarRawPromise (raw.promises or []))
      ++ (desugarShorthandMap agentId (raw.offer or {}) "offer")
      ++ (desugarShorthandMap agentId (raw.use or {}) "use");
  };

  # Strip documentation-only fields before handing `self` to `interior.nix` (0 `.drv` busts!)
  stripDocFields = b: builtins.removeAttrs b ["description"];

  # =========================================================================
  # Pass 2: Multi-root recursive agent & profile discovery
  # =========================================================================
  discoverAgentsInDir = dir:
    if !(builtins.pathExists dir)
    then {}
    else let
      entries = builtins.readDir dir;
      names = lib.sort builtins.lessThan (builtins.attrNames entries);
      mergeOne = acc: name: let
        entryType = entries.${name};
        sub = dir + "/${name}";
      in
        if entryType == "directory"
        then
          if builtins.pathExists (sub + "/agent.toml")
          then let
            b = desugarAgent (readToml (sub + "/agent.toml"));
          in
            acc
            // {
              ${b.id} = {
                dir = sub;
                boundary = b;
                hasInterior = builtins.pathExists (sub + "/interior.nix");
              };
            }
          else acc // (discoverAgentsInDir sub)
        else if entryType == "regular" && lib.hasSuffix ".toml" name && name != "agent.toml"
        then let
          b = desugarAgent (readToml sub);
        in
          acc
          // {
            ${b.id} = {
              dir = null;
              boundary = b;
              hasInterior = false;
            };
          }
        else acc;
    in
      lib.foldl' mergeOne {} names;

  discoverProfilesInDir = dir:
    lib.foldl' (acc: file: let
      p = readToml file;
    in
      acc // {${p.id} = p;}) {} (discoverTomlPathsInDir dir);

  # Merge across arbitrary roots in order (later roots override matching IDs cleanly)
  agentIndex = lib.foldl' (acc: r: acc // (discoverAgentsInDir r)) {} agentRoots;
  profileIndex = lib.foldl' (acc: r: acc // (discoverProfilesInDir r)) {} profileRoots;

  allAgentIds = lib.sort builtins.lessThan (builtins.attrNames agentIndex);
  desugaredAgents = lib.genAttrs allAgentIds (aid: agentIndex.${aid}.boundary);

  loadBoundary = name: agentIndex.${name}.boundary;
  hasInterior = name: agentIndex.${name}.hasInterior;
  loadInterior = name: import (agentIndex.${name}.dir + "/interior.nix");

  # Pure recursive P-Dual transparent profile flattening
  flattenProfiles = visited: stack: acc:
    if stack == []
    then lib.unique (lib.sort builtins.lessThan acc)
    else let
      pid = builtins.head stack;
      rest = builtins.tail stack;
    in
      if builtins.elem pid visited
      then flattenProfiles visited rest acc
      else let
        prof = profileIndex.${pid};
      in
        flattenProfiles
        (visited ++ [pid])
        ((prof.profiles or []) ++ rest)
        (acc ++ (prof.agents or []));

  isSuperagent = b: (b.contains or []) != [] || (b.profiles or []) != [];

  # Exact AttrExpr Boolean Lattice evaluator matching `Baugr.Theory.AttrExpr` & `baugr-core`
  evalAttrExpr = expr: tags: let
    k = expr.kind or "any";
  in
    if k == "atom"
    then builtins.elem expr.tag tags
    else if k == "union"
    then (evalAttrExpr expr.left tags) || (evalAttrExpr expr.right tags)
    else if k == "inter"
    then (evalAttrExpr expr.left tags) && (evalAttrExpr expr.right tags)
    else if k == "diff"
    then (evalAttrExpr expr.left tags) && !(evalAttrExpr expr.right tags)
    else if k == "compl"
    then !(evalAttrExpr expr.inner tags)
    else if k == "any"
    then true
    else if k == "none"
    then false
    else throw "verft: unknown AttrExpr kind '${k}'";

  # Namespaces outbound Offer keys as "${instance}:${key}" when explicit `instance` is set (`QA-02`)
  specsToOffersPrefixed = instancePrefix: ps:
    map (p: {
      inherit (p) ptype;
      key =
        if instancePrefix != null
        then "${instancePrefix}:${p.key}"
        else p.key;
      kind = p.cardinality;
      tags = p.tags or [];
      value = p.payload or {};
    })
    (builtins.filter (p: p.polarity == "offer") ps);

  specsToOffers = specsToOffersPrefixed null;

  expandChildren = b: let
    profRefs =
      builtins.listToAttrs
      (map (aid: {
          name = aid;
          value = {
            agent = aid;
            instance = null;
            localName = aid;
            promises = [];
          };
        })
        (flattenProfiles [] (b.profiles or []) []));
    explicitRefs =
      builtins.listToAttrs
      (map (ch: let
          inst = ch.instance or null;
          localName =
            if inst != null
            then inst
            else ch.agent;
        in {
          name = localName;
          value = {
            inherit (ch) agent;
            instance = inst;
            inherit localName;
            promises = ch.promises or [];
          };
        })
        (b.contains or []));
    merged = profRefs // explicitRefs;
  in
    map (name: merged.${name}) (lib.sort builtins.lessThan (builtins.attrNames merged));

  findLast = pred: xs: let
    matches = builtins.filter pred xs;
  in
    if matches == []
    then null
    else lib.last matches;

  bindChildUses = childBoundary: childPath: scopeOffers: localOffers: let
    uses = builtins.filter (p: p.polarity == "use") (childBoundary.promises or []);
    allOffers = scopeOffers ++ localOffers;
    pairs = lib.concatMap (r: let
      reqKind = r.cardinality;
      selector = r.selector or {kind = "any";};
    in
      if reqKind == "partitioned"
      then let
        matched =
          builtins.filter
          (o: o.ptype == r.ptype && o.kind == "partitioned" && evalAttrExpr selector o.tags)
          allOffers;
      in [
        {
          key = r.key;
          boundVal = builtins.listToAttrs (map (o: {
              name = o.key;
              inherit (o) value;
            })
            matched);
          structured = matched;
        }
      ]
      else if reqKind == "broadcast"
      then let
        matched =
          builtins.filter
          (o: o.ptype == r.ptype && evalAttrExpr selector o.tags)
          allOffers;
      in [
        {
          key = r.key;
          boundVal = builtins.listToAttrs (map (o: {
              name = o.key;
              inherit (o) value;
            })
            matched);
          structured = matched;
        }
      ]
      else let
        localHit = findLast (o: o.ptype == r.ptype && o.key == r.key) localOffers;
        scopeHit = findLast (o: o.ptype == r.ptype && o.key == r.key) scopeOffers;
      in
        if localHit != null
        then [
          {
            key = r.key;
            boundVal = localHit.value;
            structured = [localHit];
          }
        ]
        else if scopeHit != null
        then [
          {
            key = r.key;
            boundVal = scopeHit.value;
            structured = [scopeHit];
          }
        ]
        else if (r.default or null) != null
        then [
          {
            key = r.key;
            boundVal = r.default;
            structured = [
              {
                inherit (r) ptype key;
                kind = r.cardinality;
                tags = r.tags or [];
                value = r.default;
              }
            ];
          }
        ]
        else if !(r.mandatory or true) || (r.strength or "hard") == "soft" || reqKind == "budgeted"
        then []
        else throw "verft: agent '${childPath}' requires unsatisfied promise '${r.ptype}:${r.key}'")
    uses;
  in {
    bound = builtins.listToAttrs (map (x: {
        name = x.key;
        value = x.boundVal;
      })
      pairs);
    structured = builtins.listToAttrs (map (x: {
        name = x.key;
        value = x.structured;
      })
      pairs);
  };

  # Recursive Non-Piercing Binder mirroring `baugr_core::fleet::resolve_target_bindings` bit-for-bit
  resolveTree = name: prefix: inboundBound: inboundStructured: let
    b = loadBoundary name;
  in
    if !(isSuperagent b)
    then [
      {
        instancePath = prefix;
        agentName = name;
        boundary = b;
        bound = inboundBound;
      }
    ]
    else let
      children = expandChildren b;
      inboundOffers = lib.concatMap (p:
        if p.polarity == "use" && builtins.hasAttr p.key inboundStructured
        then inboundStructured.${p.key}
        else [])
      (b.promises or []);
      internalOffers = specsToOffers (b.internal_promises or []);
      childExtOffers =
        lib.concatMap (ch: specsToOffersPrefixed ch.instance ((loadBoundary ch.agent).promises or [])) children;
      scopeOffers = inboundOffers ++ internalOffers ++ childExtOffers;
    in
      lib.concatMap (ch: let
        cb = loadBoundary ch.agent;
        localOffers = specsToOffers ch.promises;
        childPath =
          if prefix == ""
          then ch.localName
          else "${prefix}/${ch.localName}";
        childRes = bindChildUses cb childPath scopeOffers localOffers;
      in
        resolveTree ch.agent childPath childRes.bound childRes.structured)
      children;

  /**
  Hard Non-Piercing NixOS Boundary Guard (`ADR-0008`).

  Forbids atomic `interior.nix` files from returning NixOS module lambdas (`{ config, ... }:`)
  and gates `nixos.imports` strictly on the factual attribute `"foreign:nixos-module"`.
  */
  assertNonPiercingNixos = agentName: boundary: nixosMod:
    if !(builtins.isAttrs nixosMod)
    then throw "verft: interior '${agentName}/interior.nix' exported a non-attrset `nixos` (${builtins.typeOf nixosMod}); `{ config, ... }:` module functions are FORBIDDEN across Σ!"
    else if (builtins.hasAttr "imports" nixosMod) && !(builtins.elem "foreign:nixos-module" (boundary.attributes or []))
    then throw "verft: agent '${agentName}' without attribute `foreign:nixos-module` may not use `nixos.imports` (prevents global NixOS `config` piercing across Σ)!"
    else nixosMod;

  resolveRootData = rootName: let
    b = loadBoundary rootName;
    leaves = resolveTree rootName "" {} {};
    leafInstances = lib.sort builtins.lessThan (map (l: l.instancePath) leaves);
    boundByInstance = builtins.listToAttrs (map (l: {
        name = l.instancePath;
        value = l.bound;
      })
      leaves);
  in {
    inherit b leaves;
    summary = {
      root_id = b.id;
      leaf_instances = leafInstances;
      bound_by_instance = boundByInstance;
    };
  };

  hasFleetRoot = builtins.hasAttr fleetRoot agentIndex;
  fleetData = resolveRootData fleetRoot;
  fleetChildren = expandChildren (loadBoundary fleetRoot);

  findTargetArch = leaves: let
    osOffers = lib.concatMap (l:
      builtins.filter (p: p.polarity == "offer" && p.ptype == "target:os") (l.boundary.promises or []))
    leaves;
  in
    if osOffers == []
    then null
    else (builtins.head osOffers).payload.arch or "x86_64-linux";

  discoveredHosts =
    if !hasFleetRoot
    then {}
    else
      builtins.listToAttrs (lib.concatMap (ch: let
        hostLeaves = builtins.filter (l: lib.hasPrefix "${ch.localName}/" l.instancePath) fleetData.leaves;
        arch = findTargetArch hostLeaves;
      in
        if arch != null
        then [
          {
            name = ch.localName;
            value = {
              inherit arch;
              leaves = hostLeaves;
            };
          }
        ]
        else [])
      fleetChildren);

  realizeHost = _hostName: hostInfo: let
    pkgs = import inputs.nixpkgs {system = hostInfo.arch;};
    agentModules =
      lib.concatMap (
        leaf:
          if hasInterior leaf.agentName
          then let
            raw = (loadInterior leaf.agentName) {
              self = stripDocFields leaf.boundary;
              inherit (leaf) bound;
              inherit pkgs lib inputs;
            };
          in
            if builtins.hasAttr "nixos" raw
            then [(assertNonPiercingNixos leaf.agentName leaf.boundary raw.nixos)]
            else []
          else []
      )
      hostInfo.leaves;
  in
    inputs.nixpkgs.lib.nixosSystem {
      system = hostInfo.arch;
      modules = agentModules;
    };

  discoverStandalonePackages = system: let
    pkgs = import inputs.nixpkgs {inherit system;};
  in
    builtins.listToAttrs (lib.concatMap (aid: let
      b = loadBoundary aid;
    in
      if !(isSuperagent b) && hasInterior aid
      then let
        raw = (loadInterior aid) {
          self = stripDocFields b;
          bound = {};
          inherit pkgs lib inputs;
        };
      in
        if builtins.hasAttr "package" raw
        then [
          {
            name = aid;
            value = raw.package;
          }
        ]
        else []
      else [])
    allAgentIds);

  discoverDevShells = system: let
    pkgs = import inputs.nixpkgs {inherit system;};
  in
    builtins.listToAttrs (lib.concatMap (aid: let
      b = loadBoundary aid;
      shellOffers = builtins.filter (p: p.polarity == "offer" && p.ptype == "dev:shell") (b.promises or []);
    in
      if shellOffers == []
      then []
      else let
        firstOffer = builtins.head shellOffers;
        shellName = firstOffer.key;
        needsCc = firstOffer.payload.needs_cc or false;
        mkShellFn =
          if needsCc
          then pkgs.mkShell
          else pkgs.mkShellNoCC;
        leaves =
          if isSuperagent b
          then (resolveRootData aid).leaves
          else [
            {
              instancePath = aid;
              agentName = aid;
              boundary = b;
              bound = {};
            }
          ];
        parts = lib.concatMap (l:
          if hasInterior l.agentName
          then let
            raw = (loadInterior l.agentName) {
              self = stripDocFields l.boundary;
              inherit (l) bound;
              inherit pkgs lib inputs;
            };
          in
            if builtins.hasAttr "devPackages" raw || builtins.hasAttr "devShellHook" raw
            then [raw]
            else []
          else [])
        leaves;
        packages = lib.concatMap (p: p.devPackages or []) parts;
        hooks = lib.concatStringsSep "\n" (builtins.filter (s: s != "") (map (p: p.devShellHook or "") parts));
      in [
        {
          name = shellName;
          value = mkShellFn {
            name = "verft-dev-${shellName}";
            inherit packages;
            shellHook = hooks;
          };
        }
      ])
    allAgentIds);

  isClosedSuperagent = b:
    isSuperagent b
    && !(builtins.any (
      p:
        p.polarity
        == "use"
        && (p.strength or "hard") == "hard"
        && (p.mandatory or true)
        && p.cardinality == "exclusive"
    ) (b.promises or []));

  allSuperagentIds = builtins.filter (aid: isClosedSuperagent (loadBoundary aid)) allAgentIds;
in {
  inherit
    assertNonPiercingNixos
    schemaCatalog
    allAgentIds
    allSuperagentIds
    desugaredAgents
    ;
  nixosConfigurations = lib.mapAttrs realizeHost discoveredHosts;
  resolvedBindings = lib.genAttrs allSuperagentIds (r: (resolveRootData r).summary);
  standalonePackages = discoverStandalonePackages;
  devShells = discoverDevShells;
}
