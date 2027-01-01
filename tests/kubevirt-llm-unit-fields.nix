{
  lib,
  pkgs,
  mkCheck,
  ubuntuConfig,
}:
let
  unit = name: modules: (ubuntuConfig modules).systemd.units.${name}.text;
  kubevirt =
    settings:
    unit "nixfleet-kubevirt-kubelet-bind.service" [
      ../modules/kubevirt.nix
      {
        nixfleet.modules.kubevirt = {
          enable = true;
        }
        // settings;
      }
    ];
  rows =
    field: render: accepted: values:
    lib.listToAttrs (
      lib.imap0 (index: value: {
        name = "${field} ${if accepted then "accepts" else "refuses"} row ${toString index}";
        value = (builtins.tryEval (builtins.deepSeq (render value) true)).success == accepted;
      }) values
    );
  controls = [
    "\n"
    "\ncontinued"
    "\r"
    "\t"
    (builtins.fromJSON ''"\u0001"'')
    (builtins.fromJSON ''"\u007f"'')
  ];
  textRows =
    field: render: good:
    rows field render true [ good ] // rows field render false (map (suffix: good + suffix) controls);
  kubeletRoot = value: kubevirt { kubeletRoot = value; };
  punctuation = "/s a/%h/$HOME/\${X}/it's\"q;data\\";
in
pkgs.runCommand "check-kubevirt-llm-unit-fields"
  {
    checkedRows = mkCheck "kubevirt-llm-unit-inputs" (
      textRows "kubeletRoot" kubeletRoot "/a"
      // rows "kubeletRoot form" kubeletRoot false [
        ""
        "a"
        "-a"
      ]
    );
    fixtures = pkgs.writeText "unit-fields.json" (
      builtins.toJSON {
        inherit punctuation;
        kubevirt = kubeletRoot punctuation;
        kubevirtDefault = kubevirt { };
      }
    );
    nativeBuildInputs = [ pkgs.python3 ];
  }
  ''
    python3 ${./kubevirt-llm-unit-exec.py} "$fixtures" "${pkgs.runtimeShell}"
    touch "$out"
  ''
