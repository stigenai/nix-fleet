{ lib, mkCheck, ubuntuConfig }:

let
  config =
    sysctl:
    ubuntuConfig [
      ../modules/sysctl.nix
      { nixfleet.modules.sysctl = { enable = true; } // sysctl; }
    ];
  name = sysctl: (config sysctl).modules.sysctl.dropInName;
  defaults = config { };
  path = "/etc/sysctl.d/99-nixfleet.conf";
  service = defaults.systemd.units."nixfleet-sysctl-apply.service".text;
  watcher = defaults.systemd.units."nixfleet-sysctl-apply.path".text;
  invalid = {
    empty = "";
    newline = "a\nb.conf";
    tab = "a\tb.conf";
    space = "a b.conf";
    specifier = "%h";
    "specifier with suffix" = "a%h.conf";
    slash = "a/b.conf";
    "parent directory" = "../a.conf";
    "leading dot" = ".a.conf";
    "leading dash" = "-a.conf";
    "missing suffix" = "a";
    "missing dot" = "aXconf";
    "trailing newline" = "a.conf\n";
  };
in
mkCheck "sysctl-drop-in-name" (
  lib.mapAttrs' (
    label: dropInName:
    lib.nameValuePair "reject ${label}" (!(builtins.tryEval (name { inherit dropInName; })).success)
  ) invalid
  // {
    "accept default" = name { } == "99-nixfleet.conf";
    "accept short name" = name { dropInName = "a.conf"; } == "a.conf";
    "accept mixed name" = name { dropInName = "_A-2.x.conf"; } == "_A-2.x.conf";
    "default file key" = builtins.hasAttr path defaults.files;
    "service condition" = lib.hasInfix "\nConditionPathExists=${path}\n" service;
    "path description" = lib.hasInfix "\nDescription=Watch ${path} for changes\n" watcher;
    "path watch" = lib.hasInfix "\nPathChanged=${path}\n" watcher;
  }
)
