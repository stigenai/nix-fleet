# Escapes option values for systemd unit text.
{
  config,
  lib,
  pkgs,
}:
rec {
  # One complete operand of an Exec line.
  execArg =
    (import "${pkgs.path}/nixos/lib/utils.nix" { inherit lib config pkgs; }).escapeSystemdExecArg;
  # A directive that takes the whole line: only specifiers expand.
  specifiers = lib.replaceStrings [ "%" ] [ "%%" ];
  # One word of a list, such as Environment= or ReadWritePaths=, and the program
  # word of an Exec line, where "$" does not expand.
  quoted = value: builtins.toJSON (specifiers value);
  # For a value that no option type checks.
  noControl =
    name: value:
    if builtins.match "[^[:cntrl:]]*" value != null then
      value
    else
      throw "${name} must not contain control characters";
}
