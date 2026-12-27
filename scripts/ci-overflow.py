#!/usr/bin/env python3
"""How many fleet-eligible CI job minutes ran on Depot. Read-only (GitHub API through gh).

  ci-overflow.py fetch ORG FIRST_DAY LAST_DAY jobs.jsonl     # days are YYYY-MM-DD, UTC
  ci-overflow.py report jobs.jsonl FROM TO                   # ISO prefixes, TO excluded
  ci-overflow.py self-test

Overflow = D / (F + D), in minutes of jobs that started in [FROM, TO). F ran on a
fleet* label. D ran on an amd64 depot* label, and the same repository, workflow and
job name (numbers ignored) ran on the fleet at least once in the file. Other Depot
jobs are pinned there and do not count. A re-run lists each job that it did not run
again a second time. That copy does not count.

ponytail: a job pinned to Depot after it ran on the fleet still counts, so use a
file whose days share one routing. A re-run of a run created before FIRST_DAY is
missed.
"""
import contextlib, io, json, os, re, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta


def gh(*args):
    attempt = 0
    while attempt < 5:
        r = subprocess.run(["gh", *args], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        if "rate limit" in r.stderr:  # shared by everything that uses the token
            print("rate limited, waiting 5 min", file=sys.stderr)
            time.sleep(300)
        else:
            time.sleep(2 ** attempt)
            attempt += 1
    sys.exit(f"gh {' '.join(args)}: {r.stderr[:300]}")


def get(path, page=1):
    return json.loads(gh("api", f"{path}&per_page=100&page={page}"))


def pages(path, key, d=None):
    d, page = d or get(path), 1
    while True:
        yield from d[key]
        if len(d[key]) < 100:
            return
        page += 1
        d = get(path, page)


def fetch(org, first, last, out):
    repos = gh("repo", "list", org, "--limit", "1000", "--json", "nameWithOwner",
               "--jq", ".[].nameWithOwner").split()
    day, end = date.fromisoformat(first), date.fromisoformat(last)
    whole, slices = f"{first}..{last}", []
    while day <= end:
        slices += [f"{day}T{h:02}:00:00Z..{day}T{h + 2:02}:59:59Z" for h in range(0, 24, 3)]
        day += timedelta(1)

    def runs(repo):
        path = f"repos/{repo}/actions/runs?created="
        d = get(path + whole)
        if d["total_count"] <= 1000:  # the API returns no more than this for a filter
            return [(repo, r["id"]) for r in pages(path + whole, "workflow_runs", d)]
        found = []
        for s in slices:
            d = get(path + s)
            if d["total_count"] > 1000:
                sys.exit(f"{repo}: more than 1000 runs in {s}, use shorter slices")
            found += [(repo, r["id"]) for r in pages(path + s, "workflow_runs", d)]
        return found

    def jobs(run):
        repo, run_id = run
        keys = ("id", "name", "workflow_name", "labels", "runner_name", "conclusion",
                "created_at", "started_at", "completed_at")
        return [{k: j[k] for k in keys} | {"repo": repo}
                for j in pages(f"repos/{repo}/actions/runs/{run_id}/jobs?filter=all", "jobs")]

    with ThreadPoolExecutor(8) as pool:
        found = [r for rs in pool.map(runs, repos) for r in rs]
        print(f"{len(found)} runs in {len(repos)} repositories", file=sys.stderr)
        with open(out + ".part", "w") as f:
            for js in pool.map(jobs, found):
                f.writelines(json.dumps(j) + "\n" for j in js)
    os.replace(out + ".part", out)  # a stopped fetch leaves no file to report on


def seconds(a, b):
    return max(0.0, (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds())


def key(j):
    return j["repo"], j["workflow_name"], re.sub(r"\d+", "N", j["name"])


def analyze(jobs, start, stop):
    jobs = [j for j in {j["id"]: j for j in jobs}.values()
            if j["runner_name"] and j["completed_at"] and j["conclusion"] != "skipped"
            and j["created_at"] <= j["completed_at"]]  # later: a copy made by a re-run
    for j in jobs:
        label = (j["labels"] or [""])[0]
        j["pool"] = ("fleet" if label.startswith("fleet") else
                     "depot" if label.startswith("depot") and "-arm" not in label else "other")
        j["min"] = seconds(j["started_at"], j["completed_at"]) / 60
    fleet = [j for j in jobs if j["pool"] == "fleet"]
    on_fleet = {key(j) for j in fleet}
    window = [j for j in jobs if start <= j["started_at"] < stop]
    f = [j for j in window if j["pool"] == "fleet"]
    d = [j for j in window if j["pool"] == "depot" and key(j) in on_fleet]
    return f, d


def report(jobs, start, stop):
    f, d = analyze(jobs, start, stop)
    fm, dm = sum(j["min"] for j in f), sum(j["min"] for j in d)
    if not fm + dm:
        sys.exit("no fleet-eligible jobs in the window")
    print(f"window {start} .. {stop}")
    print(f"overflow {100 * dm / (fm + dm):.1f}%  ({dm:.0f} of {fm + dm:.0f} eligible min)")


def self_test():
    def job(i, label, name="t (1)", created="2026-01-01T00:00:00Z", end="00:10"):
        return {"id": i, "repo": "o/r", "workflow_name": "CI", "name": name, "labels": [label],
                "runner_name": "x", "conclusion": "success", "created_at": created,
                "started_at": created, "completed_at": f"2026-01-01T{end}:00Z"}
    overflow = job(2, "depot-u", "t (2)", "2026-01-01T00:05:00Z", "00:15")
    f, d = analyze([job(1, "fleet-a", end="00:30"),
                    overflow,
                    dict(overflow),  # the same id counts once
                    # a re-run lists a job it did not run again, with a new id
                    overflow | {"id": 12, "created_at": "2026-01-01T01:00:00Z"},
                    job(3, "depot-u", "pinned"),
                    job(4, "depot-u-arm-4"),
                    job(5, "depot-u") | {"conclusion": "skipped"},
                    job(6, "depot-u") | {"runner_name": ""},
                    job(7, "depot-u") | {"completed_at": None},  # in progress
                    job(8, "depot-u", created="2025-12-31T23:59:59Z"),  # before FROM
                    job(9, "depot-u", created="2026-01-02T00:00:00Z") | {"completed_at": "2026-01-02T00:10:00Z"},  # at TO
                    job(10, "depot-u") | {"repo": "o/other"},
                    job(13, "depot-u") | {"workflow_name": "Release"},
                    job(14, "x") | {"labels": []},
                    job(11, "ubuntu-latest"),
                    job(15, "foo-runner"),
                    job(16, "depot-u-arm"),
                    job(17, "dgx"),
                    job(18, "fleet-a", "zero", end="00:00"),  # ended when created: not a copy
                    job(19, "depot-u", "zero")], "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
    assert [j["id"] for j in f] == [1, 18] and [j["id"] for j in d] == [2, 19], (f, d)
    assert d[0]["min"] == 10, d
    assert seconds("2026-01-01T00:00:01Z", "2026-01-01T00:00:00Z") == 0  # never negative

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        report([job(1, "fleet-a", end="00:20"), job(2, "depot-u")], "2026-01-01", "2026-01-02")
        report([job(1, "fleet-a"), job(2, "depot-u")], "2026-01-01", "2026-01-02")  # equal minutes
    assert "overflow 33.3%  (10 of 30 eligible min)" in out.getvalue(), out.getvalue()
    assert "overflow 50.0%  (10 of 20 eligible min)" in out.getvalue(), out.getvalue()
    assert exits(report, [], "2026-01-01", "2026-01-02")

    out = io.StringIO()  # the only fleet run of this job is before the window
    early = job(1, "fleet-a", created="2025-12-31T00:00:00Z")
    with contextlib.redirect_stdout(out):
        report([early, job(2, "depot-u")], "2026-01-01", "2026-01-02")
    assert "overflow 100.0%" in out.getvalue(), out.getvalue()

    test_gh()
    test_fetch(job)
    test_cli(job)
    print("ok")


def exits(fn, *args):
    try:
        fn(*args)
    except SystemExit:
        return True
    return False


def test_gh():
    real_run, real_sleep = subprocess.run, time.sleep
    replies = [(1, "API rate limit exceeded"), (1, "boom"), (1, "boom"), (0, "")]
    waits = []

    def run(cmd, capture_output=False, text=False):
        assert cmd == ["gh", "api"] and capture_output and text, cmd
        code, err = replies.pop(0)
        return subprocess.CompletedProcess(cmd, code, "out", err)

    subprocess.run = run
    time.sleep = waits.append
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            assert gh("api") == "out" and waits == [300, 1, 2], waits
            replies, waits[:] = [(1, "boom")] * 5, []
            assert exits(gh, "api") and waits == [1, 2, 4, 8, 16], waits
    finally:
        subprocess.run, time.sleep = real_run, real_sleep


def test_fetch(job):
    day, last = "2026-01-01", "2026-01-02"
    too_many, asked = False, set()

    def fake(*args):
        if args[0] == "repo":
            assert args == ("repo", "list", "o", "--limit", "1000", "--json", "nameWithOwner",
                            "--jq", ".[].nameWithOwner"), args
            return "o/small\no/big\n"
        url = args[1]
        assert args[0] == "api" and "&per_page=100&" in url, args
        page = int(url.rsplit("&page=", 1)[1])
        if "/jobs?" in url:  # a full first page, then one job on the second
            # filter=all: earlier attempts used runner minutes too
            assert re.fullmatch(r"repos/o/(small|big)/actions/runs/\d+/jobs\?filter=all&per_page=100&page=\d+", url), url
            run = int(url.split("/")[-2])
            ids = [run * 1000 + i for i in range(100)] if page == 1 else [run * 1000 + 100] if page == 2 else []
            return json.dumps({"jobs": [job(i, "fleet-a") for i in ids]})
        created = url.split("created=")[1].split("&")[0]
        if url.startswith("repos/o/small/"):
            total, runs = 1, [1]
        elif created == f"{day}..{last}":
            total, runs = 1001, []
        else:
            asked.add(created)
            first = created.startswith(f"{day}T00")
            # 1000 runs is the most that the API returns, so it is not too many
            total, runs = (1001 if too_many else 1000 if first else 0), [2] if first else []
        return json.dumps({"total_count": total, "workflow_runs": [{"id": r} for r in runs]})

    global gh
    real, gh = gh, fake
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()):
            out = os.path.join(tmp, "jobs.jsonl")
            fetch("o", day, last, out)
            with open(out) as fh:
                rows = [json.loads(line) for line in fh]
            got = sorted(j["id"] for j in rows)
            assert {j["repo"] for j in rows} == {"o/small", "o/big"}
            assert len(analyze(rows, day, last)[0]) == 202  # report can read what fetch wrote
            assert got == [*range(1000, 1101), *range(2000, 2101)], got
            hours = "00-02 03-05 06-08 09-11 12-14 15-17 18-20 21-23".split()
            assert asked == {f"{d}T{h[:2]}:00:00Z..{d}T{h[3:]}:59:59Z" for d in (day, last) for h in hours}, asked
            too_many = True
            assert exits(fetch, "o", day, last, out)
    finally:
        gh = real


def test_cli(job):
    with tempfile.TemporaryDirectory() as tmp:
        fake_gh, out = os.path.join(tmp, "gh"), os.path.join(tmp, "jobs.jsonl")
        with open(fake_gh, "w") as fh:
            fh.write("#!/bin/sh\n")  # lists no repository
        os.chmod(fake_gh, 0o755)
        env = os.environ | {"PATH": tmp + os.pathsep + os.environ["PATH"]}

        def cli(*args):
            return subprocess.run([sys.executable, __file__, *args], capture_output=True, text=True, env=env)

        r = cli("fetch", "o", "2026-01-01", "2026-01-01", out)
        assert r.returncode == 0 and os.path.exists(out), r.stderr
        with open(out, "w") as fh:
            fh.write(json.dumps(job(1, "fleet-a")) + "\n")
        r = cli("report", out, "2026-01-01", "2026-01-02")
        assert "overflow 0.0%" in r.stdout, r.stderr
        for bad in [], ["fetch", "o"], ["report", out], ["x", "o", "2026-01-01", "2026-01-01", out], ["x", out, "0", "1"]:
            r = cli(*bad)
            assert r.returncode == 1 and r.stderr.startswith("How many"), (bad, r.stderr)  # the usage text


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["fetch"] and len(args) == 5:
        fetch(*args[1:])
    elif args[:1] == ["report"] and len(args) == 4:
        with open(args[1]) as fh:
            report([json.loads(line) for line in fh], *args[2:])
    elif args == ["self-test"]:
        self_test()
    else:
        sys.exit(__doc__)
