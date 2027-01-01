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
