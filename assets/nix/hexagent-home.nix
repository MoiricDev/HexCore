# Declarative NixOS / systemd-tmpfiles confinement profile for /home/hexagent (W16-H2).
{ lib, pkgs, ... }:
let
  hexagentRoot = "/home/hexagent";
in
{
  users.groups.hexagent = {};
  users.users.hexagent = {
    isSystemUser = true;
    group = "hexagent";
    home = hexagentRoot;
    createHome = true;
    shell = pkgs.nologin;
  };

  systemd.tmpfiles.rules = [
    "d ${hexagentRoot} 0750 hexagent hexagent -"
    "d ${hexagentRoot}/workspace 0750 hexagent hexagent -"
    "d ${hexagentRoot}/playbooks 0750 hexagent hexagent -"
    "d ${hexagentRoot}/tools 0750 hexagent hexagent -"
    "d ${hexagentRoot}/vault 0700 hexagent hexagent -"
  ];
}
