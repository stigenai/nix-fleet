{
  lib,
  mkCheck,
  ubuntuConfig,
}:
let
  system =
    settings:
    (ubuntuConfig [
      {
        nixfleet.pullMode = lib.recursiveUpdate {
          enable = true;
          repoURL = "https://example.invalid/config.git";
          statusServer.enable = true;
        } settings;
      }
    ]).ubuntu.system;
  units = settings: (system settings).pullMode.buildCommand;
  accepts = settings: (builtins.tryEval (builtins.deepSeq (units settings) true)).success;
  rows =
    field: settings: accepted: values:
    lib.listToAttrs (
      lib.imap0 (index: value: {
        name = "${field} ${if accepted then "accepts" else "refuses"} row ${toString index}";
        value = accepts (settings value) == accepted;
      }) values
    );
  interval = value: { interval = value; };
  dotfilesPath = value: {
    homeManager.enable = true;
    homeManager.dotfilesPath = value;
  };
  bindAddress = value: { statusServer.bindAddress = value; };
  hasLine = line: text: lib.elem line (lib.splitString "\n" text);
  ascii = map (
    code: builtins.fromJSON ''"\u00${lib.fixedWidthString 2 "0" (lib.toHexString code)}"''
  ) (lib.range 1 127);
  acceptedChars = settings: lib.concatStrings (lib.filter (char: accepts (settings char)) ascii);
  digits = "0123456789";
  upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  lower = "abcdefghijklmnopqrstuvwxyz";
  statusPrefix = "ExecStart=/usr/local/bin/nixfleet node-status --port 9100 --bind 0.0.0.0";
in
mkCheck "pull-unit-fields" (
  rows "interval" interval true [
    "15min"
    "5m"
    "1h"
    "1h 30min"
    "1h30min"
    "90"
    "604800"
    "2 hours"
    "1w"
    "1d 2h 30min"
    "30s"
    "1sec"
    "1second"
    "2seconds"
    "1minute"
    "2minutes"
    "1hr"
    "1hour"
    "1day"
    "2days"
    "1week"
    "3weeks"
  ]
  // rows "interval" interval false [
    "5m\n"
    "\n5m"
    "5m\r"
    "5\tm"
    "5m\ninvalid"
    "15min\nEOF\ninvalid"
    "5m$"
    "5m`"
    "5m%"
    "5m;"
    "5m#"
    "5m\\"
    ""
    " 5m"
    "5m "
    "5  m"
    "5m  5m"
    "-5m"
    "5x"
    "5M"
    "90 5m"
    "1234567s"
    "0"
    "1h 0min"
    "1.5h"
    "500ms"
    "infinity"
  ]
  // rows "dotfilesPath" dotfilesPath true [
    ""
    "/home/a/dotfiles"
    "/home/a b"
    "it's/$USER"
    "/home/é"
  ]
  // rows "dotfilesPath" dotfilesPath false [
    "/a\n"
    "/a\nb"
    "/a\nEOF\nx"
    "/a\r"
    "/a\tb"
    (builtins.fromJSON ''"/a\u0001"'')
    (builtins.fromJSON ''"/a\u001b"'')
    (builtins.fromJSON ''"/a\u007f"'')
  ]
  // rows "bindAddress" bindAddress true [
    "0.0.0.0"
    "127.0.0.1"
    "localhost"
    "node-a.example"
    "a_b"
    "[::]"
    "[::1]"
    "[::ffff:192.0.2.1]"
  ]
  // rows "bindAddress" bindAddress false [
    ""
    " "
    "two hosts"
    "0.0.0.0 extra"
    "0.0.0.0\n"
    "0.0.0.0\ninvalid"
    "-x"
    "::1"
    "[]"
    "[::1"
    "[::1]x"
    "[fe80::1%eth0]"
    "%h"
    "$X"
    "\"a\""
    "a;b"
    "a\\"
    "a:80"
    "é"
  ]
  // {
    "interval accepts no added last character" = acceptedChars (char: interval "5m${char}") == "";
    "interval accepts only a digit before a pair" =
      acceptedChars (char: interval "${char}5m") == "123456789";
    "interval accepts only a space or a digit between pairs" =
      acceptedChars (char: interval "5m${char}5m") == " 123456789";
    "dotfilesPath accepts each character that is not a control character" =
      acceptedChars (char: dotfilesPath "/a${char}b") == lib.concatStrings (lib.sublist 31 95 ascii);
    "bindAddress accepts only a letter or a digit first" =
      acceptedChars (char: bindAddress "${char}a") == digits + upper + lower;
    "bindAddress accepts only host name characters after the first" =
      acceptedChars (char: bindAddress "a${char}") == "-." + digits + upper + "_" + lower;
    "bindAddress accepts only IPv6 characters in brackets" =
      acceptedChars (char: bindAddress "[:${char}:]") == "." + digits + ":ABCDEFabcdef";
    "status preserves a literal dotfiles path" = hasLine (
      statusPrefix + " --home-manager-path \"/home/a b/100%%h/$$USER/it's\\\"q\\\\\""
    ) (units (dotfilesPath "/home/a b/100%h/$USER/it's\"q\\"));
    "status preserves the empty argument before the verification flag" = hasLine (
      statusPrefix + " --home-manager-path \"\" --report-unchecked-health"
    ) (units (dotfilesPath "" // { verifyDeployment = true; }));
    "status uses the default arguments" = hasLine statusPrefix (units { });
    "timer uses the default interval" = hasLine "OnUnitInactiveSec=15min" (units { });
    "activation records a compound interval" =
      lib.hasInfix ''log "  Pull mode installed (timer: 1h 30min)"'' (system (interval "1h 30min"))
      .activateScript.text;
  }
)
