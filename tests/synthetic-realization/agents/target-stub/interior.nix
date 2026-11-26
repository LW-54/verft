{bound, ...}: {
  nixos = {
    networking.hostName = bound."cfg:hostname".name;
    boot.isContainer = true;
    system.stateVersion = "25.05";
  };
}
