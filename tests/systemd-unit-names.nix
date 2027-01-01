{
  lib,
  mkCheck,
  ubuntuConfig,
}:
let
  config = settings: ubuntuConfig [ { nixfleet = settings; } ];
  units = name: config { systemd.units.${name}.text = "[Service]"; };
  unitNames = name: builtins.attrNames (units name).systemd.units;
  accepts = value: (builtins.tryEval (builtins.deepSeq value true)).success;
  rows =
    field: read: expected: values:
    lib.listToAttrs (
      lib.imap0 (index: value: {
        name = "${field} row ${toString index}";
        value = accepts (read value) == expected;
      }) values
    );
  ascii = map (
    code: builtins.fromJSON ''"\u00${lib.fixedWidthString 2 "0" (lib.toHexString code)}"''
  ) (lib.range 1 127);
  acceptedChars = read: lib.concatStrings (lib.filter (char: accepts (read char)) ascii);
  digits = "0123456789";
  upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  lower = "abcdefghijklmnopqrstuvwxyz";
  probes =
    name:
    builtins.attrNames
      (ubuntuConfig [
        ../modules/model-watchdog.nix
        {
          nixfleet.modules.modelWatchdog = {
            enable = true;
            probes.${name} = {
              url = "http://127.0.0.1:8080/health";
              unit = "a.service";
            };
          };
        }
      ]).modules.modelWatchdog.probes;
  files =
    names:
    (config {
      files."/test" = {
        text = "";
        restartUnits = names;
      };
    }).files."/test".restartUnits;
  secrets =
    names: (config { secrets.items.test.restartUnits = names; }).secrets.items.test.restartUnits;
  invalidRestarts = map (name: [ name ]) [
    "$(x).service"
    "a b.service"
    "a\nb.service"
    "a\"b.service"
    "nginx"
  ];
  inference =
    watchdog: name:
    (ubuntuConfig [
      ../modules/llm-inference.nix
      {
        nixfleet.modules.modelWatchdog.enable = watchdog;
        nixfleet.modules.llmInference = {
          enable = true;
          services.${name} = {
            model = "/test.gguf";
            port = 8080;
            gpuLayers = 0;
          };
        };
      }
    ]).systemd.units;
in
mkCheck "systemd-unit-names" (
  rows "refused unit" unitNames false [
    ""
    ".."
    "a"
    "a.conf"
    ".service"
    "a\nb.service"
    "a.service\n"
    "a\tb.service"
    "a b.service"
    "a/b.service"
    "../a.service"
    "/a.service"
    "a\"b.service"
    "$(x).service"
    "`x`.service"
    "-a.service"
    ".a.service"
    "a%h.service"
    "a\\b.service"
    "é.service"
    "mnt-a\\x2db.mount"
    "-.mount"
    "a.device"
    "a.scope"
    "a.service.d/b.conf"
    "a/service"
    "aservice"
    "a."
    "a.servicetimer"
  ]
  // rows "accepted unit" unitNames true [
    "a.service"
    "a@.service"
    "a@b.timer"
    "a:b.slice"
    "_a.service"
    "a.socket"
    "a.path"
    "a.mount"
    "a.automount"
    "a.swap"
    "a.target"
    "dsv41-tp2.service"
    "dsv41-tp4.service"
    "llama-rocm-a.service"
    "dolt-server.service"
    "dspark-dsv4.service"
    "dspark-recipe.service"
    "dsv41-recipe.service"
    "glm53-flash.service"
    "glm53-recipe.service"
    "juicefs-fleet.service"
    "k0sworker.service"
    "mnt-backup.mount"
    "model-watchdog.service"
    "model-watchdog.timer"
    "nginx.service"
    "nixfleet-adblock-update.service"
    "nixfleet-adblock-update.timer"
    "nixfleet-boot-secrets.service"
    "nixfleet-cp-guard-release.service"
    "nixfleet-dns.service"
    "nixfleet-hyperscale-zpool.service"
    "nixfleet-installer-pxe-api.service"
    "nixfleet-installer-pxe.service"
    "nixfleet-installer.service"
    "nixfleet-k0s-backup.service"
    "nixfleet-k0s-backup.timer"
    "nixfleet-kata-shm.service"
    "nixfleet-kubevirt-kubelet-bind.service"
    "nixfleet-netboot-server.service"
    "nixfleet-netplan-apply.path"
    "nixfleet-netplan-apply.service"
    "nixfleet-nix-config-apply.path"
    "nixfleet-nix-config-apply.service"
    "nixfleet-sysctl-apply.path"
    "nixfleet-sysctl-apply.service"
    "nixfleet-ufw-apply.path"
    "nixfleet-ufw-apply.service"
    "nixfleet-zfs-fix.service"
    "nixfleet-zpool-health.service"
    "nixfleet-zpool-health.timer"
    "zfs-backup.service"
    "zfs-backup.timer"
  ]
  // rows "refused file restart" files false invalidRestarts
  // rows "refused secret restart" secrets false invalidRestarts
  // rows "accepted file restart" files true [
    [ "nginx.service" ]
    [ ]
  ]
  // rows "accepted secret restart" secrets true [
    [ "nginx.service" ]
    [ ]
  ]
  // rows "refused probe" probes false [
    ""
    ".."
    "../a"
    "a/b"
    ".a"
    "-a"
    "a b"
    "a\nb"
    "a\n"
    "a\"b"
    "$(x)"
    "`x`"
  ]
  // rows "accepted probe" probes true [
    "llama-a"
    "dspark-dsv4"
    "glm53-flash"
    "dsv41-tp2"
    "a.b_c"
    "a"
  ]
  // {
    "probe first character" = acceptedChars (char: probes "${char}a") == digits + upper + "_" + lower;
    "probe later character" =
      acceptedChars (char: probes "a${char}") == "-." + digits + upper + "_" + lower;
    "unit first character" =
      acceptedChars (char: unitNames "${char}a.service") == digits + upper + "_" + lower;
    "unit later character" =
      acceptedChars (char: unitNames "a${char}.service") == "-." + digits + ":@" + upper + "_" + lower;
    "activation refuses invalid unit" =
      !accepts (units "$(x).service").ubuntu.system.activateScript.text;
    "inference refuses invalid unit with watchdog" =
      !accepts (builtins.attrNames (inference true "a/b"));
    "inference refuses invalid unit without watchdog" =
      !accepts (builtins.attrNames (inference false "a/b"));
    "inference accepts valid unit with watchdog" =
      (inference true "qwen3-embedding") ? "llama-rocm-qwen3-embedding.service";
    "inference accepts valid unit without watchdog" =
      (inference false "qwen3-embedding") ? "llama-rocm-qwen3-embedding.service";
  }
)
