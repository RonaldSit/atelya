"""The three governance command lines and the files an operator names (F2, 2026-12-08).

Found by a fuzz of the arguments (atelya-internal, tools/f2_govern_fuzz.py). Each test is one
of its findings, run through the real command line as a process:

1. A path that cannot be read or written (a directory, a missing file or folder) ends the
   command with exit status 1 and one message naming the path, not with a traceback.
2. A file that is not what the command reads (a line that is not JSON, bytes that are not
   UTF-8, JSON that is not an object, a file that is not a chain) ends it the same way; the
   message names the file and the line number, never the line.
3. A command never overwrites its own input: --out (or --ledger) naming a file the command
   reads is refused and the file is unchanged.
4. <data dir>/.erasure_key given as the op-log is refused and stays as it is (read as an
   op-log its bytes were a "torn tail", moved out of the file).
5. A damaged erasure key is one message, and nothing is changed.
6. `atelya-anchor latest --label` for a label the ledger does not have says so.
7. Every --selftest passes whatever key variables the environment holds.

This file is identical in atelya-internal and atelya-public.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
GOV, ATT, ANC = "amem_governance.py", "amem_attest.py", "amem_anchor.py"
MARKER = "LINE-MARKER-QZJXKW"
LINES = [
    {"op": "add", "id": "aaaaaaaaaaaa", "text": "alpha desk planter", "created_at": 1700000000.0},
    {"op": "add", "id": "bbbbbbbbbbbb", "text": "kettle north route", "created_at": 1700000100.0},
    {"op": "forget", "id": "aaaaaaaaaaaa", "reason": "user"},
]
# every governance command that reads an op-log, with the options it needs
GOV_COMMANDS = {
    "audit": [],
    "summary": [],
    "conflicts": [],
    "lineage": ["--id", "aaaaaaaaaaaa"],
    "provenance": ["--id", "aaaaaaaaaaaa"],
    "erase": ["--match", "alpha"],
    "retention": ["--max-active", "5"],
    "attest": [],
    "verify-chain": [],
    "repair": ["--quarantine-bad-lines"],
    "list-quarantine": [],
    "release": ["--id", "aaaaaaaaaaaa"],
}


def run(script, *args, **env):
    e = {k: v for k, v in os.environ.items() if not k.startswith("AMEM_")}
    e.update(env)
    return subprocess.run(
        [sys.executable, str(REPO / script), *map(str, args)],
        capture_output=True,
        text=True,
        env=e,
        timeout=300,
    )


def refused(r, *named):
    """Exit status 1 and a message, no traceback; the message holds every string of named."""
    said = r.stdout + r.stderr
    assert r.returncode == 1, (r.returncode, said)
    assert "Traceback" not in said, said
    assert said.strip(), "no message"
    for n in named:
        assert str(n) in said, (n, said)
    return said


def oplog(d):
    p = d / "user_x.jsonl"
    p.write_text("".join(json.dumps(x) + "\n" for x in LINES))
    return p


def v1_chain(d):
    p = oplog(d)
    r = run(ATT, "attest", p)
    assert r.returncode == 0, r.stderr
    return p, Path(str(p) + ".attest.jsonl")


def v2_chain(d):
    p = oplog(d)
    r = run(GOV, "attest", "--v2", p)
    assert r.returncode == 0, r.stderr
    return p, Path(str(p) + ".attest.jsonl")


def files(d):
    """Every file under d with its bytes; the empty lock files of the op-log lock are left out."""
    return {
        str(p.relative_to(d)): p.read_bytes()
        for p in sorted(d.rglob("*"))
        if p.is_file() and not p.name.endswith(".lock")
    }


# ---------------------------------------------------------------- 1. paths


@pytest.mark.parametrize("cmd", sorted(GOV_COMMANDS))
def test_an_oplog_path_that_is_a_directory(tmp_path, cmd):
    d = tmp_path / "store.jsonl"
    d.mkdir()
    refused(run(GOV, cmd, d, *GOV_COMMANDS[cmd]), d)
    assert files(tmp_path) == {}


def _key_cases():
    out = []
    for cmd in ("attest", "verify-chain"):
        out.append((GOV, [cmd, "<in>"], "--keyfile"))
    for cmd in ("attest", "verify", "root"):
        out.append((ATT, [cmd, "<in>"], "--keyfile"))
    for cmd in ("anchor", "check", "latest"):
        for opt in ("--keyfile", "--chain-keyfile"):
            out.append((ANC, [cmd, "<in>", "--ledger", "<ledger>"], opt))
    return out


@pytest.mark.parametrize(
    "script,args,opt", _key_cases(), ids=lambda v: v if isinstance(v, str) else v[0]
)
@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_a_key_file_that_cannot_be_read(tmp_path, script, args, opt, kind):
    op, chain = v1_chain(tmp_path)
    key = tmp_path / "keys" / "k.txt"
    if kind == "directory":
        key.mkdir(parents=True)
    src = (
        chain if args[0] in ("verify-chain", "verify", "root", "anchor", "check", "latest") else op
    )
    argv = [
        str(src) if a == "<in>" else str(tmp_path / "ledger.jsonl") if a == "<ledger>" else a
        for a in args
    ]
    before = files(tmp_path)
    refused(run(script, *argv, opt, key), key)
    assert files(tmp_path) == before


def _out_cases():
    return [
        (GOV, ["attest", "<op>"], "--out"),
        (GOV, ["attest", "--v2", "<op>"], "--out"),
        (GOV, ["audit", "<op>"], "--out"),
        (GOV, ["export-digest", "<chain2>"], "--out"),
        (ATT, ["attest", "<op>"], "--out"),
        (ANC, ["anchor", "<chain1>"], "--ledger"),
    ]


@pytest.mark.parametrize(
    "script,args,opt", _out_cases(), ids=lambda v: v if isinstance(v, str) else "-".join(v[:2])
)
@pytest.mark.parametrize("kind", ["missing folder", "directory"])
def test_an_output_that_cannot_be_written(tmp_path, script, args, opt, kind):
    if "<chain2>" in args:
        op, chain = v2_chain(tmp_path)
    else:
        op, chain = v1_chain(tmp_path)
    out = (
        tmp_path / "no_such_folder" / "out.jsonl"
        if kind == "missing folder"
        else tmp_path / "a_folder"
    )
    if kind == "directory":
        out.mkdir()
    argv = [
        str(op) if a == "<op>" else str(chain) if a in ("<chain1>", "<chain2>") else a for a in args
    ]
    before = files(tmp_path)
    refused(run(script, *argv, opt, out), out)
    after = files(tmp_path)
    after.pop(".erasure_key", None)  # attest --v2 may make the data dir's key before it writes
    before.pop(".erasure_key", None)
    assert after == before


# ---------------------------------------------------------------- 2. content


def _not_json(d, kind):
    p = d / "input.jsonl"
    good = json.dumps(LINES[0]) + "\n"
    if kind == "a line that is not JSON":
        p.write_text(good + f"{MARKER} is not JSON\n" + good)
    elif kind == "not UTF-8":
        p.write_bytes(good.encode() + b"\xff\xfe" + MARKER.encode() + b"\x80\n")
    else:
        p.write_text(f'1\n"{MARKER}"\n[1]\nnull\n')
    return p


CONTENT = ["a line that is not JSON", "not UTF-8", "JSON that is not an object"]


@pytest.mark.parametrize("cmd", ["attest", "verify", "root"])
@pytest.mark.parametrize("kind", CONTENT)
def test_atelya_attest_on_a_file_that_is_not_json_objects(tmp_path, cmd, kind):
    p = _not_json(tmp_path, kind)
    before = files(tmp_path)
    said = refused(run(ATT, cmd, p), p)
    assert MARKER not in said
    if kind == "a line that is not JSON":
        assert "line 2" in said
    assert files(tmp_path) == before


@pytest.mark.parametrize("cmd", ["anchor", "check"])
@pytest.mark.parametrize("kind", CONTENT)
def test_atelya_anchor_on_a_chain_that_is_not_json_objects(tmp_path, cmd, kind):
    p = _not_json(tmp_path, kind)
    before = files(tmp_path)
    said = refused(run(ANC, cmd, p, "--ledger", tmp_path / "ledger.jsonl"), p)
    assert MARKER not in said
    assert files(tmp_path) == before


@pytest.mark.parametrize("cmd", ["anchor", "check", "latest"])
@pytest.mark.parametrize("kind", CONTENT)
def test_atelya_anchor_on_a_ledger_that_is_not_json_objects(tmp_path, cmd, kind):
    _op, chain = v1_chain(tmp_path)
    ledger = _not_json(tmp_path, kind)
    before = files(tmp_path)
    said = refused(run(ANC, cmd, chain, "--ledger", ledger), ledger)
    assert MARKER not in said
    assert files(tmp_path) == before


def test_the_root_of_a_file_that_is_not_a_chain(tmp_path):
    p = oplog(tmp_path)
    refused(run(ATT, "root", p), p, "not an attestation chain")


def test_latest_for_a_label_the_ledger_does_not_have(tmp_path):
    _op, chain = v1_chain(tmp_path)
    ledger = tmp_path / "ledger.jsonl"
    assert run(ANC, "anchor", chain, "--ledger", ledger, "--label", "prod").returncode == 0
    refused(
        run(ANC, "latest", "--ledger", ledger, "--label", "staging"), "no checkpoints for label"
    )
    assert run(ANC, "latest", "--ledger", ledger, "--label", "prod").returncode == 0


def test_a_digest_file_that_is_not_text(tmp_path):
    _op, chain = v2_chain(tmp_path)
    junk = tmp_path / "digest.bin"
    junk.write_bytes(bytes(range(256)))
    before = files(tmp_path)
    r = run(
        GOV,
        "anchor-ots",
        "--digest-file",
        junk,
        "--calendar",
        "http://127.0.0.1:9",
        "--timeout",
        "1",
    )
    refused(r)
    assert files(tmp_path) == before


# ---------------------------------------------------------------- 3. the input is never the output


def _same_file_cases():
    return [
        (GOV, ["attest", "<op>", "--out", "<op>"], "<op>"),
        (GOV, ["attest", "--v2", "<op>", "--out", "<op>"], "<op>"),
        (GOV, ["audit", "<op>", "--out", "<op>"], "<op>"),
        (GOV, ["attest", "<op>", "--keyfile", "<key>", "--out", "<key>"], "<key>"),
        (GOV, ["export-digest", "<chain2>", "--out", "<chain2>"], "<chain2>"),
        (GOV, ["anchor-ots", "--digest-file", "<digest>", "--out", "<digest>"], "<digest>"),
        (GOV, ["verify-chain", "<chain2>", "--oplog", "<op>", "--out", "<op>"], "<op>"),
        (GOV, ["verify-ots", "<key>", "<chain2>", "--out", "<chain2>"], "<chain2>"),
        (ATT, ["attest", "<op>", "--out", "<op>"], "<op>"),
        (ATT, ["attest", "<op>", "--keyfile", "<key>", "--out", "<key>"], "<key>"),
        (ANC, ["anchor", "<chain1>", "--ledger", "<chain1>"], "<chain1>"),
        (ANC, ["check", "<chain1>", "--ledger", "<chain1>"], "<chain1>"),
        (ANC, ["anchor", "<chain1>", "--keyfile", "<key>", "--ledger", "<key>"], "<key>"),
        (ANC, ["anchor", "<chain1>", "--chain-keyfile", "<key>", "--ledger", "<key>"], "<key>"),
    ]


@pytest.mark.parametrize(
    "script,args,target",
    _same_file_cases(),
    ids=lambda v: v if isinstance(v, str) else "-".join(v),
)
@pytest.mark.parametrize("spelling", ["the same path", "another spelling"])
def test_an_output_that_is_the_commands_own_input(tmp_path, script, args, target, spelling):
    if "<chain2>" in args or "<digest>" in args:
        op, chain = v2_chain(tmp_path)
    else:
        op, chain = v1_chain(tmp_path)
    key, digest = tmp_path / "key.txt", tmp_path / "digest.txt"
    key.write_text("a key of the test\n")
    if "<digest>" in args:
        assert run(GOV, "export-digest", chain, "--out", digest).returncode == 0
    paths = {"<op>": op, "<chain1>": chain, "<chain2>": chain, "<key>": key, "<digest>": digest}
    argv, seen = [], False
    for a in args:
        if a in paths:
            p = str(paths[a])
            if a == target and seen and spelling == "another spelling":
                p = os.path.join(os.path.dirname(p), ".", "..", tmp_path.name, os.path.basename(p))
            seen = seen or a == target
            argv.append(p)
        else:
            argv.append(a)
    before = files(tmp_path)
    refused(run(script, *argv), paths[target].name, "names a file this command reads")
    assert files(tmp_path) == before


# ---------------------------------------------------------------- 4. and 5. the erasure key


@pytest.mark.parametrize("cmd", sorted(GOV_COMMANDS))
def test_the_erasure_key_is_not_read_as_an_oplog(tmp_path, cmd):
    oplog(tmp_path)
    key = tmp_path / ".erasure_key"
    key.write_bytes(
        b"\x01" * 9 + b"\n" + b"\x02" * 22
    )  # 32 bytes, the last "line" without a newline
    before = files(tmp_path)
    extra = ["--apply"] if cmd == "repair" else ["--hard"] if cmd in ("erase", "retention") else []
    refused(run(GOV, cmd, key, *GOV_COMMANDS[cmd], *extra), ".erasure_key")
    assert files(tmp_path) == before


@pytest.mark.parametrize(
    "argv",
    [
        ["attest", "--v2", "<op>"],
        ["verify-chain", "<chain>"],
        ["provenance", "<op>", "--id", "aaaaaaaaaaaa"],
        ["erase", "<op>", "--match", "kettle", "--hard"],
        ["retention", "<op>", "--max-active", "0", "--hard"],
    ],
    ids=lambda a: a[0],
)
def test_a_damaged_erasure_key_is_one_message_and_nothing_changes(tmp_path, argv):
    p, chain = v2_chain(tmp_path)
    (tmp_path / ".erasure_key").write_bytes(b"short")
    before = files(tmp_path)
    paths = {"<op>": str(p), "<chain>": str(chain)}
    refused(run(GOV, *[paths.get(a, a) for a in argv]), "32-byte key")
    assert files(tmp_path) == before


@pytest.mark.parametrize(
    "argv",
    [["attest", "--v2", "<op>"], ["erase", "<op>", "--match", "kettle", "--hard"]],
    ids=lambda a: a[0],
)
def test_a_damaged_erasure_key_without_a_chain(tmp_path, argv):
    """The commands that would make the key on first need find a damaged one."""
    p = oplog(tmp_path)
    (tmp_path / ".erasure_key").write_bytes(b"short")
    before = files(tmp_path)
    refused(run(GOV, *[str(p) if a == "<op>" else a for a in argv]), "32-byte key")
    assert files(tmp_path) == before


def _not_a_chain(d, kind):
    if kind == "the erasure key":
        p = d / ".erasure_key"
        p.write_bytes(bytes(range(1, 33)))
    elif kind == "a text file":
        p = d / "notes.txt"
        p.write_text(f"{MARKER}\n")
    elif kind == "bytes that are not UTF-8":
        p = d / "blob.bin"
        p.write_bytes(b"\xff\xfe\x00\n")
    else:  # JSON objects that are no chain: another store's op-log
        p = d / "other.jsonl"
        p.write_bytes(oplog(d).read_bytes())
    return p


@pytest.mark.parametrize(
    "kind", ["the erasure key", "a text file", "bytes that are not UTF-8", "another op-log"]
)
def test_attest_v2_into_a_file_that_is_there_and_is_no_chain(tmp_path, kind):
    """`attest --v2 --out F` extends the chain in F. An F that is something else is refused
    with one message: no traceback, no advice to repair F as an op-log, F as it was."""
    p = oplog(tmp_path)
    out = _not_a_chain(tmp_path, kind)
    before = files(tmp_path)
    said = refused(run(GOV, "attest", "--v2", str(p), "--out", str(out)), str(out))
    assert "repair" not in said and MARKER not in said, said
    assert files(tmp_path) == before


# ---------------------------------------------------------------- 7. selftests


@pytest.mark.parametrize("script", [GOV, ATT, ANC])
def test_a_selftest_passes_with_key_variables_in_the_environment(script):
    r = run(
        script,
        "--selftest",
        AMEM_ATTEST_KEY="a key of the environment",
        AMEM_ANCHOR_KEY="another key",
    )
    assert r.returncode == 0, r.stdout[-600:] + r.stderr[-600:]
    assert "Traceback" not in r.stdout + r.stderr


def test_the_anchor_selftest_leaves_the_environment_as_it_was(monkeypatch, capsys):
    sys.path.insert(0, str(REPO))
    import amem_anchor

    monkeypatch.setenv("AMEM_ATTEST_KEY", "a key of the environment")
    monkeypatch.delenv("AMEM_ANCHOR_KEY", raising=False)
    assert amem_anchor.main(["--selftest"]) == 0
    capsys.readouterr()
    assert os.environ.get("AMEM_ATTEST_KEY") == "a key of the environment"
    assert "AMEM_ANCHOR_KEY" not in os.environ


@pytest.mark.parametrize("name", ["amem_governance", "amem_attest", "amem_anchor"])
def test_a_closed_pipe_is_not_turned_into_a_message(monkeypatch, name):
    """main() of a longer-lived caller: a BrokenPipeError stays what it is (SIGPIPE is cli()'s)."""
    sys.path.insert(0, str(REPO))
    mod = __import__(name)

    def closed(*_a):
        raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(mod, "_command", closed)
    with pytest.raises(BrokenPipeError):
        mod.main(["--selftest"])
