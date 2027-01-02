{
  lib,
  mkCheck,
  ubuntuConfig,
}:
let
  render =
    settings:
    (ubuntuConfig [
      ../modules/hyperscale.nix
      ../modules/k0s.nix
      {
        nixfleet.modules.hyperscale = {
          enable = true;
        }
        // settings;
      }
    ]).systemd.units."nixfleet-hyperscale-zpool.service".text;
  rows =
    field: accepted: values:
    lib.listToAttrs (
      lib.imap0 (index: disk: {
        name = "${field} accepted ${lib.boolToString accepted} row ${toString index}";
        value =
          (builtins.tryEval (
            builtins.deepSeq (render {
              ${field} = [
                [
                  "/dev/b"
                  disk
                ]
              ];
            }) true
          )).success == accepted;
      }) values
    );
  hostile = ''/dev/a b/%h$X/it's"q\;x'';
  escaped = ''"/dev/a b/%%h$$X/it's\"q\\;x"'';
  plain = "/dev/disk/by-id/wwn-0xA";
  valid = [
    plain
    "/dev/é"
    ""
    hostile
  ];
  invalid = map (suffix: "/dev/b" + suffix) [
    "\n"
    "\nExecStart=/bin/false"
    "\r"
    "\t"
    (builtins.fromJSON ''"\u0001"'')
    (builtins.fromJSON ''"\u007f"'')
  ];
  mirror = disk: [
    [
      disk
      "/dev/b"
    ]
  ];
  hasLine = settings: line: lib.elem line (lib.splitString "\n" (render settings));
  pool = "ExecStart=/usr/local/bin/nixfleet-hyperscale-zpool";
  luks = "ExecStart=/usr/local/bin/nixfleet-hyperscale-luks";
  scratch = "${pool} scratch /var/lib/k0s";
  linstor = "${pool} linstor none mirror";
  encrypted = disk: {
    linstorMirrors = mirror disk;
    linstorEncrypted = true;
  };
in
mkCheck "hyperscale-unit-fields" (
  rows "scratchMirrors" true valid
  // rows "scratchMirrors" false invalid
  // rows "linstorMirrors" true valid
  // rows "linstorMirrors" false invalid
  // lib.listToAttrs (
    map
      (disk: {
        name = "bare disk ${disk}";
        value = hasLine { scratchMirrors = mirror disk; } "${scratch} mirror ${disk} /dev/b";
      })
      [
        "/"
        "/dev/B"
        "/dev/a,"
        "/dev/a."
        "/dev/a_"
        "/dev/a+"
        "/dev/a:"
        "/dev/a@"
        "/dev/a-"
      ]
  )
  // {
    "scratch literal" = hasLine {
      scratchMirrors = mirror hostile;
    } "${scratch} mirror ${escaped} /dev/b";
    "linstor literal" = hasLine { linstorMirrors = mirror hostile; } "${linstor} ${escaped} /dev/b";
    "luks literal" = hasLine (encrypted hostile) "${luks} ${escaped} /dev/b";
    "mapped literal" =
      hasLine (encrypted hostile) ''${linstor} "/dev/mapper/linstor-it's\"q\\;x" /dev/mapper/linstor-b'';
    "mapped expansions" =
      hasLine (encrypted "/dev/a%h$X") ''${linstor} "/dev/mapper/linstor-a%%h$$X" /dev/mapper/linstor-b'';
    "scratch single disk" = hasLine { scratchMirrors = [ [ hostile ] ]; } "${scratch} ${escaped}";
    "scratch plain" = hasLine { scratchMirrors = mirror plain; } "${scratch} mirror ${plain} /dev/b";
    "linstor plain" = hasLine { linstorMirrors = mirror plain; } "${linstor} ${plain} /dev/b";
    "luks plain" = hasLine (encrypted plain) "${luks} ${plain} /dev/b";
    "empty alone" = hasLine { scratchMirrors = mirror ""; } ''${scratch} mirror "" /dev/b'';
    "percent alone" = hasLine {
      scratchMirrors = mirror "/dev/a%";
    } ''${scratch} mirror "/dev/a%%" /dev/b'';
    "dollar alone" = hasLine {
      scratchMirrors = mirror "/dev/a$X";
    } ''${scratch} mirror "/dev/a$$X" /dev/b'';
    "space alone" = hasLine {
      scratchMirrors = mirror "/dev/a b";
    } ''${scratch} mirror "/dev/a b" /dev/b'';
    "backslash alone" = hasLine {
      scratchMirrors = mirror ''/dev/a\b'';
    } ''${scratch} mirror "/dev/a\\b" /dev/b'';
    "single quote alone" = hasLine {
      scratchMirrors = mirror "/dev/a'b";
    } ''${scratch} mirror "/dev/a'b" /dev/b'';
    "double quote alone" = hasLine {
      scratchMirrors = mirror "/dev/a\"b";
    } ''${scratch} mirror "/dev/a\"b" /dev/b'';
    "semicolon alone" = hasLine {
      scratchMirrors = mirror "/dev/a;b";
    } ''${scratch} mirror "/dev/a;b" /dev/b'';
  }
)
