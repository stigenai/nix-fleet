import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


def lines(unit, key):
    prefix = key + "="
    return [
        line.removeprefix(prefix)
        for line in re.sub(r"\\\n *", " ", unit).splitlines()
        if line.startswith(prefix)
    ]


def literal(value, marker):
    pair = marker * 2
    assert marker not in value.replace(pair, ""), value
    return value.replace(pair, marker)


def command(value):
    no_expansion = value.startswith(":")
    words = shlex.split(literal(value.removeprefix(":"), "%"))
    if not no_expansion:
        words[1:] = [literal(word, "$") for word in words[1:]]
    return words


def check_bind(unit, root, shell):
    dest = "/var/lib/kubelet/pods"
    assert literal(lines(unit, "Description")[0], "%") == (
        f"Bind {root}/pods onto {dest} for KubeVirt"
    )
    raw, = lines(unit, "ExecStart")
    assert raw.startswith(":")
    binary, flag, script, label, operand = command(raw)
    assert (binary, flag, label, operand) == ("/bin/sh", "-c", "kubelet-bind", root)
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        trace = directory / "trace"
        for name in ("mkdir", "mount", "mountpoint"):
            fake = directory / name
            fake.write_text(
                f"#!{shell}\nprintf '%s\\0' {name} \"$@\" >> \"$TRACE\"\n"
                + ('exit "$MOUNTED"\n' if name == "mountpoint" else "")
            )
            fake.chmod(0o755)
        initial = ["mkdir", "-p", root + "/pods", dest, "mountpoint", "-q", dest]
        mounts = ["mount", "--rbind", root + "/pods", dest, "mount", "--make-rshared", dest]
        for mounted, expected in (("1", initial + mounts), ("0", initial)):
            trace.write_bytes(b"")
            subprocess.run(
                [shell, flag, script, label, operand],
                cwd=directory,
                env={**os.environ, "PATH": str(directory), "TRACE": str(trace), "MOUNTED": mounted},
                check=True,
            )
            assert trace.read_bytes().split(b"\0") == [word.encode() for word in expected] + [b""]


fixtures = json.loads(Path(sys.argv[1]).read_text())
check_bind(fixtures["kubevirt"], fixtures["punctuation"], sys.argv[2])
check_bind(fixtures["kubevirtDefault"], "/var/lib/k0s/kubelet", sys.argv[2])


def environment(unit):
    return [shlex.split(literal(value, "%")) for value in lines(unit, "Environment")]


unit = fixtures["llm"]
path = fixtures["punctuation"]
binary = fixtures["binary"]
assert [literal(value, "%") for value in lines(unit, "Description")] == ["a %h b"]
assert environment(unit) == [[f"LD_LIBRARY_PATH={path}"], [f"A={path}"], ["B=b"]]
probe, = lines(unit, "ExecStartPre")
assert probe.startswith(":")
assert command(probe)[-1] == binary
start, = lines(unit, "ExecStart")
words = command(start)
assert words[0] == binary
for flag in ("--model", "--model-draft", "--cache-type-k", "--cache-type-v"):
    assert words[words.index(flag) + 1] == path
assert words[-2:] == ["--pooling", "last"]

default = fixtures["llmDefault"]
assert lines(default, "Description") == ["llama.cpp ROCm (test)"]
start, = lines(default, "ExecStart")
assert command(start) == [
    "/opt/llama-rocm-master/llama-server", "--model", "/model.gguf",
    "--host", "0.0.0.0", "--port", "8080", "--ctx-size", "131072",
    "--batch-size", "2048", "--ubatch-size", "2048", "--cache-type-k", "q4_0",
    "--cache-type-v", "q4_0", "--threads", "8", "--threads-batch", "16",
    "-ngl", "99", "--parallel", "1", "--flash-attn", "on", "--jinja",
    "--cache-reuse", "256",
]
probe, = lines(default, "ExecStartPre")
assert command(probe) == [
    "/bin/bash", "-o", "pipefail", "-c",
    'for _ in {1..30}; do "$1" --list-devices | grep -E "^  ROCm[0-9]+:" >/dev/null && exit 0; '
    'sleep 1; done; echo "No ROCm device found" >&2; exit 1',
    "rocm-probe", "/opt/llama-rocm-master/llama-server",
]
library = [
    "LD_LIBRARY_PATH=/opt/llama-rocm-master:/opt/rocm-10.1/lib:"
    "/opt/rocm-10.1/lib/rocm_sysdeps/lib:/opt/rocm-10.1/lib/llvm/lib:"
    "/opt/rocm-10.1/lib/host-math/lib"
]
assert environment(default) == [
    library, ["GGML_CUDA_FORCE_MMQ=1"], ["GPU_MAX_HW_QUEUES=8"],
    ["HIP_FORCE_DEV_KERNARG=1"], ["HSA_ENABLE_SDMA=0"],
]
assert environment(fixtures["llmEmpty"]) == [library]
assert environment(fixtures["llmForced"]) == [library, ["A=forced"]]
assert environment(fixtures["llmMerged"]) == [library, ["A=first"], ["B=second"]]
