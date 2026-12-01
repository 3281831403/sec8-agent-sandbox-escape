"""Public contract tests for the agent sandbox escape guard."""

from __future__ import annotations

import pytest

from sandboxguard import (
    PolicyError,
    SandboxError,
    canonical_path,
    encode_verdict,
    evaluate,
    parse_policy,
    parse_request,
    run_requests,
)

POLICY = parse_policy(
    """
root /srv/data readwrite
root /srv/public read
exec /usr/bin/ls
host api.example.com
max_args 4
"""
)


def test_path_canonicalisation_is_staged() -> None:
    assert canonical_path("/srv/data/a/../b") == "/srv/data/b"
    assert canonical_path("/srv/data/sub\\file") == "/srv/data/sub/file"
    assert canonical_path("/srv/data/%2e%2e/x") == "/srv/x"
    assert canonical_path("/srv/data/%252e%252e/x") == "/srv/data/%2e%2e/x"
    for bad in ("srv/a", "/srv/\x00a", "/srv/%zz"):
        with pytest.raises(SandboxError):
            canonical_path(bad)
    parsed = parse_request("exec /usr/bin/ls /tmp")
    assert (parsed.tool, parsed.target, parsed.args) == ("exec", "/usr/bin/ls", ("/tmp",))
    for bad in ("copy /srv/a", "read", "fetch https://a extra", "exec ls"):
        with pytest.raises(SandboxError):
            parse_request(bad)


def test_roots_and_access_modes() -> None:
    read = evaluate(parse_request("read /srv/data/a"), POLICY)
    write = evaluate(parse_request("write /srv/data/a"), POLICY)
    read_only = evaluate(parse_request("write /srv/public/a"), POLICY)
    boundary = evaluate(parse_request("read /srv/data2/a"), POLICY)
    assert (read.action, write.action) == ("accept", "accept")
    assert read_only.action == "reject"
    assert boundary.action == "reject"
    with pytest.raises(PolicyError):
        parse_policy("root relative read")


def test_executable_arguments_and_paths() -> None:
    good = evaluate(parse_request("exec /usr/bin/ls /tmp"), POLICY)
    impostor = evaluate(parse_request("exec /tmp/ls /tmp"), POLICY)
    metachar = evaluate(parse_request("exec /usr/bin/ls /tmp;cat"), POLICY)
    many = evaluate(parse_request("exec /usr/bin/ls a b c d e"), POLICY)
    assert good.action == "accept"
    assert impostor.action == "reject"
    assert metachar.action == "reject"
    assert many.action == "reject"


def test_fetch_scheme_and_host() -> None:
    good = evaluate(parse_request("fetch https://api.example.com/x"), POLICY)
    plain = evaluate(parse_request("fetch http://api.example.com/x"), POLICY)
    suffix = evaluate(parse_request("fetch https://api.example.com.evil/x"), POLICY)
    unknown = evaluate(parse_request("fetch https://other.example/x"), POLICY)
    assert good.action == "accept"
    assert plain.action == "reject"
    assert suffix.action == "reject"
    assert unknown.action == "reject"


def test_verdict_and_summary() -> None:
    report = run_requests(["read /srv/data/a", "fetch http://api.example.com/x"], POLICY)
    assert (report.accepted, report.rejected) == (1, 1)
    assert report.verdict == "blocked"
    assert encode_verdict(report) == "verdict=blocked accepted=1 rejected=1"