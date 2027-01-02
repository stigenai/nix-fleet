# Split each Exec line as systemd does, then run the shell scripts with fake
# programs. Data from an option must reach a program as one unchanged argument.
import json
import os
import shlex
import subprocess
import sys

cases = json.load(open(sys.argv[1]))
directory, url, rev = cases["dir"], cases["url"], cases["rev"]

# The fake git reports the pinned revision only after a checkout.
FAKE = """#!{python}
import json, os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
open("calls", "a").write(json.dumps([name] + args) + "\\n")
if name == "ip":
    print(os.environ["IP_LINE"])
if "get-url" in args:
    sys.exit(1)
if "checkout" in args:
    open("done", "w")
if "rev-parse" in args and "HEAD" in args:
    print(os.environ["REV"] if os.path.exists("done") else "old")
""".format(python=sys.executable)

os.mkdir("bin")
for name in ["git", "getent", "ip"]:
    with open("bin/" + name, "w") as out:
        out.write(FAKE)
    os.chmod("bin/" + name, 0o755)
env = dict(os.environ, PATH=os.path.abspath("bin") + ":" + os.environ["PATH"])
env.update(REV=rev, IP_LINE=cases["lanLine"])


def commands(unit, key):
    """The argument vectors of each `key=` line.

    systemd expands "%" in all words. It expands "$" only in the arguments of an
    Exec line, not in the program word and not in Environment=.
    """
    text = unit.replace("\\\n", " ")
    for line in text.splitlines():
        if line.startswith(key + "="):
            value = line[len(key) + 1 :].lstrip("+-")
            words = [a.replace("%%", "%") for a in shlex.split(value)]
            if key.startswith("Exec"):
                words[1:] = [a.replace("$$", "$") for a in words[1:]]
            yield words


def run(argv):
    """Run the `-c` script of a command and return the calls it made."""
    at = next(i for i, a in enumerate(argv) if a in ("/bin/sh", "/bin/bash"))
    for name in ["calls", "done"]:
        if os.path.exists(name):
            os.remove(name)
    shell = os.path.basename(argv[at])
    subprocess.run([shell, *argv[at + 1 :]], env=env, check=True, timeout=10)
    assert not os.path.exists("pwned"), argv
    return [json.loads(line) for line in open("calls")]


def check(label, actual, expected):
    assert actual == expected, f"{label}: {actual!r} != {expected!r}"


for name, recipe in [("dsv4", "dspark-recipe.service"), ("glm", "glm53-recipe.service")]:
    [argv] = commands(cases[name][recipe], "ExecStart")
    calls = run(argv)
    check(name + " add", [c[-1] for c in calls if "add" in c], [url])
    check(name + " set-url", [c[-1] for c in calls if "set-url" in c], [url])
    check(name + " checkout", [c[-1] for c in calls if "checkout" in c], [rev])

# The six start and stop lines whose program path holds option data.
simple = cases["simple"]
programs = []
for case, unit, root, scripts in [
    ("dsv4Simple", "dspark-dsv4.service", simple, ["start-deepseek-v4-flash-dspark.sh", "stop-deepseek-v4-flash-dspark.sh"]),
    ("glmSimple", "glm53-flash.service", simple, ["start.sh", "stop.sh"]),
    ("tp2Simple", "dsv41-tp2.service", "/home/" + simple + "/src/dsv41", ["start.sh", "stop.sh"]),
]:
    for key, script in zip(["ExecStart", "ExecStop"], scripts):
        [argv] = commands(cases[case][unit], key)
        programs.append((f"{case} {key}", argv, [f"{root}/{script}"]))
wrong = [f"{label}: {actual!r} != {expected!r}" for label, actual, expected in programs if actual != expected]
assert not wrong, "\n".join(wrong)

dsv4 = cases["dsv4"]["dspark-dsv4.service"]
check("dsv4 start", list(commands(dsv4, "ExecStart")), [[directory + "/start-deepseek-v4-flash-dspark.sh"]])
check("dsv4 stop", list(commands(dsv4, "ExecStop")), [[directory + "/stop-deepseek-v4-flash-dspark.sh"]])
pre = list(commands(dsv4, "ExecStartPre"))
shells = [c for c in pre if "/bin/sh" in c]
check("dsv4 DNS wait", run(shells[0]), [["getent", "hosts", cases["registry"]]])
check("dsv4 patches", len(shells), 3)
for argv in shells[1:]:
    check("dsv4 git -C", [c[1:3] for c in run(argv)], [["-C", directory]] * 2)
installs = [c[-1] for c in pre if c[0] == "/usr/bin/install"]
check(
    "dsv4 install",
    installs,
    [directory + "/patches/hotfix-sparse-mla-barrier.py", directory + "/patches/flashinfer-4732.patch"],
)

glm = cases["glm"]["glm53-flash.service"]
check("glm start", list(commands(glm, "ExecStart")), [[directory + "/start.sh"]])
check("glm stop", list(commands(glm, "ExecStop")), [[directory + "/stop.sh"]])

# Each value holds a "%". A lone one in any line is a specifier that systemd expands.
for name, units in cases.items():
    if isinstance(units, dict):
        for unit, text in units.items():
            for line in text.splitlines():
                if not line.startswith("#"):
                    check(f"{name} {unit} lone %", "%" in line.replace("%%", ""), False)

# Directives that take the whole line: only specifiers need an escape.
escaped = directory.replace("%", "%%")
for name, units in [("dsv4", cases["dsv4"]), ("glm", cases["glm"])]:
    for unit, text in units.items():
        check(f"{name} {unit} directory", "WorkingDirectory=" + escaped in text.splitlines(), True)
check("dsv4 condition", f"ConditionPathExists={escaped}/start-deepseek-v4-flash-dspark.sh" in dsv4.splitlines(), True)
check("glm condition", f"ConditionPathExists={escaped}/start.sh" in glm.splitlines(), True)

# The DeepSeek recipe directory is below the home directory of the user.
home = "/home/" + directory
tp2 = cases["tp2"]["dsv41-tp2.service"]
check("tp2 start", list(commands(tp2, "ExecStart")), [[home + "/src/dsv41/start.sh"]])
check("tp2 stop", list(commands(tp2, "ExecStop")), [[home + "/src/dsv41/stop.sh"]])
check(
    "tp2 environment",
    [a for c in commands(tp2, "Environment") for a in c],
    ["HOME=" + home, f"PATH={home}/.local/bin:/usr/local/bin:/usr/bin:/bin", "FOREGROUND=1", "PREPARE=0"],
)
tp4 = [a for c in commands(cases["tp4"]["dsv41-tp4.service"], "Environment") for a in c]
check("tp4 environment", [tp4[0], tp4[2], tp4[3]], ["HOME=" + home, "AUTO_DOWNLOAD=0", f"RECIPE={home}/src/ds41f-4x"])

[wait] = commands(cases["tp4Lan"]["dsv41-tp4.service"], "ExecStartPre")
check("tp4 LAN wait", [c[0] for c in run(wait)], ["ip"])
