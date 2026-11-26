{pkgs, ...}: {
  devPackages = [pkgs.jq];
  devShellHook = "export VERFT_SYNTHETIC_DEV=1";
}
