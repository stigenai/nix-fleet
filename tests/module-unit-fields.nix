# Module options that go into systemd unit text (nixfleet-uysqbg).
{
  lib,
  mkCheck,
  ubuntuConfig,
}:
let
  char = code: builtins.fromJSON ''"\u00${code}"'';
  # One bad value for each way in: a second directive, and each kind of control character.
  bad = good: [
    "${good}\nExecStart=/bin/false"
    "${good}\n"
    "${good}\r"
    "${good}\tx"
    "${good}${char "7f"}"
  ];
  forces = value: (builtins.tryEval (builtins.deepSeq value true)).success;
  hasLine = line: text: lib.elem line (lib.splitString "\n" text);

  # `render` gives the unit text for one value of one option.
  field = name: render: good: {
    "${name} accepts a valid value" = forces (render good);
    "${name} refuses control characters" = lib.all (value: !forces (render value)) (bad good);
  };

  unit = modules: name: (ubuntuConfig modules).systemd.units.${name}.text;

  doltUnit =
    settings:
    unit [
      ../modules/dolt.nix
      {
        nixfleet.modules.dolt = {
          enable = true;
        }
        // settings;
      }
    ] "dolt-server.service";
  doltConfigFile =
    value:
    doltUnit {
      serverConfigFile = value;
      provisionRemoteRoot = false;
    };
  k0sUnit =
    settings:
    unit [
      ../modules/k0s.nix
      {
        nixfleet.k0s.worker = {
          enable = true;
        }
        // settings;
      }
    ] "k0sworker.service";
  juicefsUnit =
    mountPoint:
    unit [
      ../modules/juicefs.nix
      {
        nixfleet.modules.juicefs = {
          enable = true;
          inherit mountPoint;
        };
      }
    ] "juicefs-fleet.service";
  dnsTimer =
    updateSchedule:
    unit [
      ../modules/dns.nix
      {
        nixfleet.modules.dns = {
          enable = true;
          adblock = {
            enable = true;
            inherit updateSchedule;
          };
        };
      }
    ] "nixfleet-adblock-update.timer";
  backup =
    name: settings:
    unit [
      ../modules/k0s-backup.nix
      {
        nixfleet.k0sBackup = {
          enable = true;
          nfs = "192.0.2.10:/backup";
          recipients = [ "age1example" ];
        }
        // settings;
      }
    ] "nixfleet-k0s-backup.${name}";

  dolt = doltUnit {
    user = "a b";
    group = "c";
    dataDir = ''/srv/a b/100%h/$HOME/it's"q'';
  };
  # The path above as systemd must read it from a quoted word.
  quotedDir = ''"/srv/a b/100%%h/$$HOME/it's\"q"'';
  k0s = k0sUnit {
    tokenPath = "/etc/k0s/a b/%h/$T";
    systemReservedMemory = "4Gi";
    extraKubeletArgs = [
      "--max-pods=200"
      "--node-labels=a=$b"
    ];
  };
  gates = "--feature-gates=ClusterTrustBundle=true,ClusterTrustBundleProjection=true,PodCertificateRequest=true";
in
mkCheck "module-unit-fields" (
  field "dolt user" (user: doltUnit { inherit user; }) "dolt"
  // field "dolt group" (group: doltUnit { inherit group; }) "dolt"
  // field "dolt dataDir" (dataDir: doltUnit { inherit dataDir; }) "/srv/a b"
  // field "dolt serverConfigFile" doltConfigFile "/etc/dolt/a b.yaml"
  // field "k0s version" (version: k0sUnit { inherit version; }) "v1.36.4+k0s.1"
  // field "k0s tokenPath" (tokenPath: k0sUnit { inherit tokenPath; }) "/etc/k0s/a b"
  // field "k0s systemReservedMemory" (
    systemReservedMemory: k0sUnit { inherit systemReservedMemory; }
  ) "78Gi"
  // field "k0s extraKubeletArgs" (arg: k0sUnit { extraKubeletArgs = [ arg ]; }) "--max-pods=200"
  // field "juicefs mountPoint" juicefsUnit "/mnt/a b"
  // field "dns updateSchedule" dnsTimer "*-*-* 04:00:00 UTC"
  // field "k0s-backup nfs" (nfs: backup "service" { inherit nfs; }) "192.0.2.10:/a b"
  // field "k0s-backup onCalendar" (
    onCalendar: backup "timer" { inherit onCalendar; }
  ) "*-*-* 02:00:00 UTC"
  // {
    "dolt chown gets one owner operand and one path" =
      hasLine ''ExecStartPre=+/bin/chown -R "a b:c" ${quotedDir}'' dolt;
    "dolt ReadWritePaths stays one path" =
      hasLine ''ReadWritePaths="/srv/a b/100%%h/$HOME/it's\"q"'' dolt;
    "dolt WorkingDirectory escapes specifiers" =
      hasLine ''WorkingDirectory=/srv/a b/100%%h/$HOME/it's"q'' dolt;
    "dolt config path stays one argument" = lib.hasInfix ''sql-server --config "/etc/a b/$$c.yaml"'' (
      doltConfigFile "/etc/a b/$c.yaml"
    );
    "k0s passes each flag as one argument" =
      hasLine ''ExecStart=/usr/local/bin/k0s worker "--kubelet-extra-args=--system-reserved=memory=4Gi ${gates} --max-pods=200 --node-labels=a=$$b" "--token-file=/etc/k0s/a b/%%h/$$T"'' k0s;
    "juicefs umount gets one mount point" =
      lib.any (lib.hasSuffix ''/bin/juicefs umount "/mnt/a b/%%h/$$x"'') (
        lib.splitString "\n" (juicefsUnit "/mnt/a b/%h/$x")
      );
    "juicefs Description escapes specifiers" = hasLine "Description=JuiceFS mount at /mnt/100%%h" (
      juicefsUnit "/mnt/100%h"
    );
    "k0s-backup NFS stays one assignment" = hasLine ''Environment="NFS=host:/a b=c/100%%h/$x"'' (
      backup "service" { nfs = "host:/a b=c/100%h/$x"; }
    );
    "k0s-backup default calendar is unchanged" = hasLine "OnCalendar=*-*-* 02:00:00 UTC" (
      backup "timer" { }
    );
  }
)
