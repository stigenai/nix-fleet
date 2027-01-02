# Account and apt names go into the root activation script as they are, so their
# option types must refuse each value that a shell or a tool can read as more
# than one name.
{
  lib,
  mkCheck,
  ubuntuConfig,
}:
let
  accepts = value: (builtins.tryEval (builtins.deepSeq value value)).success;
  config = settings: ubuntuConfig [ { nixfleet = settings; } ];
  rows =
    field: read: expected: values:
    builtins.listToAttrs (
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

  accountFields = {
    "user key" = name: builtins.attrNames (config { users.${name} = { }; }).users;
    "group key" = name: builtins.attrNames (config { groups.${name} = { }; }).groups;
    "primary group" = name: (config { users.a.group = name; }).users.a.group;
    "extra group" = name: (config { users.a.extraGroups = [ name ]; }).users.a.extraGroups;
  };
  aptFields = {
    "apt package" = name: (config { apt.packages = [ name ]; }).apt.packages;
    "apt absent" = name: (config { apt.absent = [ name ]; }).apt.absent;
    "apt hold" = name: (config { apt.hold = [ name ]; }).apt.hold;
  };

  accountRows =
    field: read:
    rows "refused ${field}" read false [
      "$(x)"
      "`x`"
      "a b"
      "a\nb"
      "a\n"
      ""
      "-a"
      ".a"
      "a,b"
      "a:b"
      "a/b"
      "a@b"
      "a$"
      "a\"b"
      "a'b"
    ]
    // rows "accepted ${field}" read true [
      "root"
      "_www"
      "1000"
      "com.apple.x"
      "deploy-1"
      "Pkg"
    ]
    // {
      "${field} first character" = acceptedChars (char: read "${char}a") == digits + upper + "_" + lower;
      "${field} later character" =
        acceptedChars (char: read "a${char}") == "-." + digits + upper + "_" + lower;
    };
  aptRows =
    field: read:
    rows "refused ${field}" read false [
      "$(x)"
      "-oX=y"
      "a b"
      ""
      "Pkg"
      "pkg=1.0"
      "pkg/release"
      "a:"
      "a:$(x)"
      "a:b c"
      "a:-b"
      "a:b:c"
    ]
    // rows "accepted ${field}" read true [
      "linux-image-generic"
      "libstdc++6"
      "libc6:i386"
    ]
    // {
      "${field} first character" = acceptedChars (char: read "${char}a") == digits + lower;
      "${field} later character" = acceptedChars (char: read "a${char}") == "+-." + digits + lower;
      "${field} arch first character" = acceptedChars (char: read "a:${char}") == digits + lower;
      "${field} arch later character" = acceptedChars (char: read "a:a${char}") == "-" + digits + lower;
    };

  script = settings: (config settings).ubuntu.system.activateScript.text;
in
mkCheck "activation-names" (
  lib.concatMapAttrs accountRows accountFields
  // lib.concatMapAttrs aptRows aptFields
  // {
    "activation refuses a bad user key" =
      !accepts (script {
        users."$(x)" = { };
      });
    "activation refuses a bad group key" =
      !accepts (script {
        groups."$(x)" = { };
      });
  }
)
