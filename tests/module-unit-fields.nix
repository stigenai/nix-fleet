# Module options that go into systemd unit text (nixfleet-uysqbg).
{
  lib,
  pkgs,
  mkCheck,
  mkNixFleetConfiguration,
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
    user = "a b%h";
    group = "c%h";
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
  dgxUnits =
    names: modules:
    let
      units =
        (mkNixFleetConfiguration {
          system = "aarch64-linux";
          modules = [
            {
              nixfleet.host = {
                name = "a";
                base = "dgx";
                addr = lib.mkDefault "192.0.2.10";
              };
            }
          ]
          ++ modules;
        }).config.nixfleet.systemd.units;
    in
    lib.genAttrs names (name: units.${name}.text);

  deepseek =
    variant: settings:
    dgxUnits
      [
        "dsv41-recipe.service"
        "dsv41-${variant}.service"
      ]
      [
        ../modules/deepseek-v41.nix
        {
          nixfleet.modules.deepseekV41 = {
            enable = true;
            inherit variant;
            nodes =
              lib.imap0
                (index: name: {
                  inherit name index;
                  hostname = name;
                })
                (
                  lib.take (if variant == "tp4" then 4 else 2) [
                    "a"
                    "b"
                    "c"
                    "d"
                  ]
                );
          };
        }
        settings
      ];
  dsUser = variant: user: deepseek variant { nixfleet.modules.deepseekV41 = { inherit user; }; };
  dsAddr = addr: deepseek "tp4" { nixfleet.host.addr = addr; };

  dsv4 =
    settings:
    dgxUnits
      [
        "dspark-recipe.service"
        "dspark-dsv4.service"
      ]
      [
        ../modules/dspark-dsv4.nix
        (import ./fixtures/spark-dsv4.nix { nodeRank = 0; })
        { nixfleet.modules.dsparkDsv4 = settings; }
      ];
  glm =
    settings:
    dgxUnits
      [
        "glm53-recipe.service"
        "glm53-flash.service"
      ]
      [
        ../modules/dspark-glm53.nix
        (import ./fixtures/spark-glm53.nix { nodeRank = 0; })
        { nixfleet.modules.dsparkGlm53 = settings; }
      ];

  spark =
    label: render:
    field "${label} user" (user: render { inherit user; }) "deploy"
    // field "${label} recipeDir" (recipeDir: render { inherit recipeDir; }) "/opt/a b"
    // field "${label} recipeUrl" (recipeUrl: render { inherit recipeUrl; }) "https://example.invalid/r"
    // field "${label} recipeRev" (recipeRev: render { inherit recipeRev; }) "abc1234";
  glmSetting = key: value: glm { settings.${key} = lib.mkForce value; };

  # Path and shell data with each character that can change a command.
  hostile = ''/srv/a b/%h/$HOME/it's"q;touch pwned'';
  url = "https://example.invalid/a b;touch pwned'$HOME%h";
  rev = "r;touch pwned'$HOME%h";
  # A registry host cannot hold a slash.
  registry = ''reg.io a'b"c;touch pwned$HOME%h'';
  lan = "1'0;touch pwned.$HOME.%h";

  # A path that systemd accepts as a program word.
  simple = "/srv/a b/$x/%h";

  # What systemd must run, and the data it must pass on.
  execCases = pkgs.writeText "exec-cases.json" (
    builtins.toJSON {
      inherit
        url
        rev
        registry
        simple
        ;
      dir = hostile;
      lanLine = " ${lan}.";
      dsv4 = dsv4 {
        user = "u%h";
        recipeDir = hostile;
        recipeUrl = url;
        recipeRev = rev;
        image = "${registry}/x:1";
      };
      glm = glm {
        user = "u%h";
        recipeDir = hostile;
        recipeUrl = url;
        recipeRev = rev;
        settings = {
          MODEL = lib.mkForce "org/n%h";
          MODEL_REVISION = lib.mkForce "r%h";
        };
      };
      dsv4Simple = dsv4 { recipeDir = simple; };
      glmSimple = glm { recipeDir = simple; };
      tp2Simple = dsUser "tp2" simple;
      tp2 = dsUser "tp2" hostile;
      tp4 = dsUser "tp4" hostile;
      tp4Lan = dsAddr "${lan}.9";
    }
  );

  gates = "--feature-gates=ClusterTrustBundle=true,ClusterTrustBundleProjection=true,PodCertificateRequest=true";

  rows = mkCheck "module-unit-rows" (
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
        hasLine ''ExecStartPre=+/bin/chown -R "a b%%h:c%%h" ${quotedDir}'' dolt;
      "dolt User escapes specifiers" = hasLine "User=a b%%h" dolt;
      "dolt Group escapes specifiers" = hasLine "Group=c%%h" dolt;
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
    // field "deepseek tp4 user" (dsUser "tp4") "deploy"
    // field "deepseek tp2 user" (dsUser "tp2") "deploy"
    // field "deepseek tp4 host address" dsAddr "192.0.2.10"
    // spark "dsv4" dsv4
    // field "dsv4 image" (image: dsv4 { inherit image; }) "registry.example.com/x/y:1@sha256:deadbeef"
    // spark "glm53" glm
    // field "glm53 settings.MODEL" (glmSetting "MODEL") "org/name"
    // field "glm53 settings.MODEL_REVISION" (glmSetting "MODEL_REVISION") "abc1234"
  );
in
pkgs.runCommand "check-module-unit-fields" {
  inherit rows;
  nativeBuildInputs = [ pkgs.python3 ];
} "python3 ${./module-unit-exec.py} ${execCases} && touch $out"
