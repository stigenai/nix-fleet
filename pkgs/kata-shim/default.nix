# The Kata shim from our fork, stigenai/kata-containers, branch stigen/<version>.
# The fork adds one patch to the release: virtio-mem for x86_64, so that a VM
# can change its memory while it runs. Remove this package when a Kata release
# has the patch.
{
  lib,
  rustPlatform,
  fetchFromGitHub,
  cmake,
  perl,
  pkg-config,
  protobuf,
}:

rustPlatform.buildRustPackage {
  pname = "kata-shim";
  version = "4.5.0-stigen1";

  src = fetchFromGitHub {
    owner = "stigenai";
    repo = "kata-containers";
    rev = "4eb16b755793e50297c85f339bcea5ee30abd8d0";
    hash = "sha256-7p+x4qYhnASxpuaEgQ4PJ4BSajyU2hTJEMFEmDjhv90=";
  };
  cargoHash = "sha256-CnCqw9yE+8iog9aMmq2HjV7flcU1CX7N6Q6uQUZkfsI=";

  nativeBuildInputs = [
    cmake
    perl
    pkg-config
    protobuf
    rustPlatform.bindgenHook
  ];
  dontUseCmakeConfigure = true;

  # The Makefile makes config.rs from its template and then runs cargo.
  buildPhase = ''
    runHook preBuild
    make -C src/runtime-rs LIBC=gnu HYPERVISOR=qemu USE_BUILTIN_DB=false containerd-shim-kata-v2
    runHook postBuild
  '';
  doCheck = false; # the fork runs the tests
  installPhase = ''
    runHook preInstall
    install -D -m 0755 target/*/release/containerd-shim-kata-v2 $out/bin/containerd-shim-kata-v2
    runHook postInstall
  '';

  meta = {
    description = "Kata Containers runtime-rs shim with virtio-mem on q35";
    homepage = "https://github.com/stigenai/kata-containers";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
  };
}
