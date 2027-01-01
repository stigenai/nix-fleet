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
  binary = "/s a/%h/$HOME/\${X};data/x";
  llm =
    settings: service:
    unit "llama-rocm-test.service" [
      ../modules/llm-inference.nix
      {
        nixfleet.modules.llmInference = {
          enable = true;
          services.test = {
            model = "/model.gguf";
            port = 8080;
          }
          // service;
        }
        // settings;
      }
    ];
  llmField = name: value: llm { } { ${name} = value; };
  envName = name: llmField "rocmEnv" { ${name} = "a"; };
  llmRows =
    textRows "binary" (llmField "binary") "/a"
    // textRows "ldLibraryPath" (llmField "ldLibraryPath") "/a"
    // textRows "rocmEnv value" (value: llmField "rocmEnv" { A = value; }) "a"
    // textRows "rocmEnv name" envName "A"
    // textRows "model" (llmField "model") "/a"
    // textRows "draft.model" (model: llmField "draft" { inherit model; }) "/a"
    // textRows "cacheTypeK" (llmField "cacheTypeK") "q4_0"
    // textRows "cacheTypeV" (llmField "cacheTypeV") "q4_0"
    // textRows "description" (llmField "description") "a"
    // textRows "extraFlags" (value: llmField "extraFlags" [ value ]) "a"
    // rows "binary form" (llmField "binary") false [
      ""
      "llama"
      "+/a"
      "/"
      "/a/"
      "/a\"b"
      "/a'b"
      "/a\\b"
    ]
    // rows "binary form" (llmField "binary") true [
      "/a"
      "/a b/c"
      "/é"
    ]
    // rows "rocmEnv name form" envName false [
      ""
      "1A"
      "A B"
      "A=B"
      "A-B"
      "%h"
    ]
    // rows "rocmEnv name form" envName true [
      "_A"
      "A_1"
    ]
    // rows "description form" (llmField "description") false [ "a\\" ]
    // rows "description form" (llmField "description") true [ "" ]
    // rows "extraFlags form" (value: llmField "extraFlags" [ value ]) false [ "a\\" ]
    // rows "extraFlags form" (value: llmField "extraFlags" [ value ]) true [
      ""
      "--pooling last"
    ]
    // rows "rocmLibPath default" (value: llm { rocmLibPath = value; } { }) false [ "/a\n" ]
    // rows "rocmRuntimePath default" (value: llm { rocmRuntimePath = value; } { }) false [ "/a\n" ];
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
      // llmRows
    );
    fixtures = pkgs.writeText "unit-fields.json" (
      builtins.toJSON {
        inherit punctuation binary;
        kubevirt = kubeletRoot punctuation;
        kubevirtDefault = kubevirt { };
        llm = llm { } {
          inherit binary;
          description = "a %h b";
          ldLibraryPath = punctuation;
          rocmEnv = {
            A = punctuation;
            B = "b";
          };
          model = punctuation;
          draft.model = punctuation;
          cacheTypeK = punctuation;
          cacheTypeV = punctuation;
          extraFlags = [ "--pooling last" ];
        };
        llmDefault = llm { } { };
        llmEmpty = llmField "rocmEnv" { };
        llmForced = llmField "rocmEnv" (lib.mkForce { A = "forced"; });
        llmMerged = llmField "rocmEnv" (
          lib.mkMerge [
            { A = "first"; }
            { B = "second"; }
          ]
        );
      }
    );
    nativeBuildInputs = [ pkgs.python3 ];
  }
  ''
    python3 ${./kubevirt-llm-unit-exec.py} "$fixtures" "${pkgs.runtimeShell}"
    touch "$out"
  ''
