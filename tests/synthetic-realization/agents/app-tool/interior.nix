{
  pkgs,
  bound,
  ...
}: let
  hasBanner = bound.features."status-banner".enabled or false;
  pkg = pkgs.writeShellScriptBin "synthetic-app-tool" ''
    echo "verft-synthetic-ok:${
      if hasBanner
      then "banner"
      else "plain"
    }"
  '';
in {
  package = pkg;
  nixos = {
    environment.systemPackages = [pkg];
  };
}
