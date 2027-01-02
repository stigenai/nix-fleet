# Free-form values (paths, secret names, user fields) go into the root activation
# script. Each one must be one literal argument there, so that no shell runs a
# command from it.
{
  lib,
  pkgs,
  ubuntuConfig,
}:
let
  host = settings: (ubuntuConfig [ { nixfleet = settings; } ]).ubuntu.system;
  secretFile = pkgs.writeText "secret" "plain";

  # `value` gives each field its text. `tag` names the field in that text.
  fixture = value: safe: {
    safeActivationPaths = safe;
    files.${"/fx dir/${value "file"}"} = {
      text = "content";
      restartUnits = [ "a.service" ];
    };
    secrets = {
      secretsDir = "/fx dir/${value "secretsdir"}";
      sshHostKeyPath = "/fx dir/${value "hostkey"}";
      ageKeyPath = "/fx dir/${value "agekey"}";
      items.${value "name"} = {
        source = secretFile;
        path = "/fx dir/${value "dest"}";
        mode = value "mode";
        owner = value "owner";
        group = value "group";
        restartUnits = [ "b.service" ];
      };
    };
    groups.grp = { };
    users.usr = {
      home = "/h/${value "home"}";
      shell = "/h/${value "shell"}";
      description = value "description";
    };
  };

  # Evaluation: "$(x)" is only inside single quotes, and no single-quoted word
  # that holds it is inside double quotes.
  tagged = tag: "$(x)-${tag}";
  tags = [
    "file"
    "secretsdir"
    "hostkey"
    "agekey"
    "name"
    "dest"
    "mode"
    "owner"
    "group"
    "home"
    "shell"
    "description"
  ];
  quoted =
    line:
    let
      parts = lib.splitString "'" (builtins.replaceStrings [ "'\\''" ] [ "" ] line);
      step =
        state: part:
        let
          inside = lib.mod state.index 2 == 1;
        in
        {
          index = state.index + 1;
          doubles = state.doubles + (if inside then 0 else lib.length (lib.splitString "\"" part) - 1);
          ok = state.ok && (!lib.hasInfix "$(x)" part || inside && lib.mod state.doubles 2 == 0);
        };
    in
    (lib.foldl' step {
      index = 0;
      doubles = 0;
      ok = true;
    } parts).ok;
  evalFailures =
    label: expected: script:
    let
      lines = lib.splitString "\n" (builtins.unsafeDiscardStringContext script);
    in
    map (line: "${label}: not quoted: ${line}") (
      lib.filter (line: lib.hasInfix "$(x)" line && !quoted line) lines
    )
    ++ map (tag: "${label}: no line holds ${tag}") (
      lib.filter (tag: !lib.any (lib.hasInfix (tagged tag)) lines) expected
    );
  text = settings: (host settings).activateScript.text;
  failures =
    lib.concatMap (safe: evalFailures "safe=${lib.boolToString safe}" tags (text (fixture tagged safe)))
      [
        false
        true
      ]
    ++ evalFailures "old ageKeyPath" [ "agekey" ] (text {
      ageKeyPath = "/fx dir/${tagged "agekey"}";
    })
    ++ lib.optional (
      !lib.hasInfix "--comment 'O'\\''Brien'" (text {
        users.usr.description = "O'Brien";
      })
    ) "a description with a single quote";

  # Build: run the emitted steps with stubs. "touch marker" must not run.
  # The brackets show that the restart test does not read a path as a regex.
  hostile = tag: "$(touch marker) [${tag}]";
  script = text (fixture hostile false);
  sectionOf =
    body: from: to:
    "# Step ${from}:"
    + lib.head (lib.splitString "# Step ${to}:" (lib.last (lib.splitString "# Step ${from}:" body)));
  section = sectionOf script;
  steps = pkgs.writeText "steps" (section "2" "4" + section "5" "7" + section "9" "9b");

  # A mode or an owner that starts with "-" must not be an option of chmod or chown.
  optionLike = {
    mode = "-R";
    owner = "--reference=/x";
    group = "g";
  };
  optionSteps = pkgs.writeText "option-steps" (
    sectionOf (text {
      directories."/fx dir/d" = optionLike;
      files."/fx dir/f" = optionLike // {
        text = "content";
      };
      secrets = {
        secretsDir = "/fx dir/sec";
        sshHostKeyPath = "/fx dir/k";
        items.s = optionLike // {
          source = secretFile;
          path = "/fx dir/s";
        };
      };
    }) "4" "7"
  );

  # Only the directory step of the darwin backend takes a mode and an owner.
  darwinText =
    (import ../backends/darwin/compile.nix {
      inherit lib pkgs;
      config.nixfleet = {
        host.base = "darwin";
        directories."/d" = optionLike;
        safeActivationPaths = false;
        hooks = {
          preActivate = "";
          postActivate = "";
        };
      };
    }).config.content.system.activationScripts.postActivation.text;

  # A source below a store output can hold a space.
  spacedSource = "${
    pkgs.runCommand "spaced-source" { } "mkdir $out; echo plain > $out/'my file'"
  }/my file";

  # A space and a quote are valid in a file path and a secret name.
  spaced = host {
    files."/etc/from-source".source = spacedSource;
    secrets.items.from-source = {
      source = spacedSource;
      path = "/run/from-source";
    };
    files."/etc/a b/c d".text = "content";
    files."/etc/$(touch pwned)'x".text = "content";
    secrets.items."s p" = {
      source = secretFile;
      path = "/run/s p";
    };
  };
in
assert lib.assertMsg (failures == [ ]) (lib.concatStringsSep "\n" failures);
assert lib.hasInfix "chmod -- -R /d" darwinText;
assert lib.hasInfix "chown -- '--reference=/x:g' /d" darwinText;
pkgs.runCommand "check-activation-quoting" { } ''
  test -f ${spaced}/etc/etc/'a b/c d'
  test -f ${spaced}/etc/etc/'$(touch pwned)'"'"'x'
  test -f ${spaced}/secrets/'s p.age'
  test "$(cat ${spaced}/etc/etc/from-source)" = plain
  test "$(cat ${spaced}/secrets/from-source.age)" = plain

  root="$PWD/root"
  # Move each destination into the build directory. /etc/nix is from nix-config.nix.
  sed -E -e "s|'/fx dir|'$root/fx dir|g" -e "s| /etc/nix| $root/etc/nix|g" \
    -e 's#/nix/store/[^/ ]+/bin/(age|ssh-to-age) #\1 #g' ${steps} > steps
  mkdir -p "$root/fx dir"
  : > "$root/fx dir/"'$(touch marker) [hostkey]'

  cat > run <<'RUN'
  set -euo pipefail
  log() { :; }
  getent() { return 1; }
  id() { return 1; }
  groupadd() { :; }
  useradd() { printf '%s\n' "$@" >> useradd.args; }
  chmod() { printf '%s\n' "$@" >> chmod.args; }
  chown() { printf '%s\n' "$@" >> chown.args; }
  systemctl() { printf '%s\n' "$*" >> systemctl.args; }
  ssh-to-age() { echo identity; }
  age() { cp "$6" "$5"; }
  CHANGED_UNITS=
  source ./steps
  RUN

  bash run
  test ! -e marker
  grep -Fx '/h/$(touch marker) [home]' useradd.args
  grep -Fx '/h/$(touch marker) [shell]' useradd.args
  grep -Fx '$(touch marker) [description]' useradd.args
  grep -Fx '$(touch marker) [mode]' chmod.args
  grep -Fx '$(touch marker) [owner]:$(touch marker) [group]' chown.args
  test "$(cat "$root/fx dir/"'$(touch marker) [file]')" = content
  test "$(cat "$root/fx dir/"'$(touch marker) [dest]')" = plain
  test -d "$root/fx dir/"'$(touch marker) [secretsdir]'
  grep -Fx 'restart --no-block a.service' systemctl.args
  grep -Fx 'restart --no-block b.service' systemctl.args

  # Nothing changed, so no unit restarts.
  rm systemctl.args
  bash run
  test ! -e marker
  test ! -e systemctl.args

  sed -E -e "s|'/fx dir|'$root/fx dir|g" -e "s| /etc/nix| $root/etc/nix|g" \
    -e 's#/nix/store/[^/ ]+/bin/(age|ssh-to-age) #\1 #g' ${optionSteps} > steps
  : > "$root/fx dir/k"
  sed -i -E 's/^(chmod|chown)\(\).*/\1() { echo "$*" >> \1.lines; }/' run
  bash run
  for p in d f s; do
    grep -Fx -- "-- -R $root/fx dir/$p" chmod.lines
    grep -Fx -- "-- --reference=/x:g $root/fx dir/$p" chown.lines
  done
  touch $out
''
