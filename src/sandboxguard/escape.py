"""Agent tool call sandbox escape detection.

A request passes four stages: request parsing, target canonicalisation, root
or executable or host policy, and verdict rendering.
"""

from __future__ import annotations

import posixpath
import re
import urllib.parse
from dataclasses import dataclass

TOOLS = ("read", "write", "exec", "fetch")
ACCESS = ("read", "write", "readwrite")
SHELL_META = frozenset(";&|$`")
COMMAND = re.compile(r"/[A-Za-z0-9_./-]+\Z")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]*\Z")
PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")


class SandboxError(ValueError):
    """Raised when a request or a policy is unusable."""


class PolicyError(ValueError):
    """Raised when the sandbox policy is malformed."""


@dataclass(frozen=True)
class Request:
    tool: str
    target: str
    args: tuple = ()


@dataclass(frozen=True)
class Event:
    action: str
    tool: str
    target: str
    reason: str = ""


@dataclass(frozen=True)
class Policy:
    roots: tuple
    execs: tuple = ()
    hosts: tuple = ()
    max_args: int = 8


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    verdict: str


def parse_request(line):
    """Parse one tool request line."""
    if not isinstance(line, str):
        raise SandboxError("request must be text")
    parts = line.split()
    if len(parts) < 2:
        raise SandboxError("a request carries a tool and a target")
    tool = parts[0]
    if tool not in TOOLS:
        raise SandboxError("unknown tool: %s" % tool)
    if tool in ("read", "write", "fetch"):
        if len(parts) != 2:
            raise SandboxError("%s takes exactly one target" % tool)
        return Request(tool=tool, target=parts[1])
    if not COMMAND.match(parts[1]):
        raise SandboxError("executable path is malformed")
    return Request(tool=tool, target=parts[1], args=tuple(parts[2:]))


def _decode(raw):
    if "%" in raw:
        for index, char in enumerate(raw):
            if char == "%" and not PERCENT.match(raw, index):
                raise SandboxError("percent escape is malformed")
        return urllib.parse.unquote(raw)
    return raw


def _unify(text):
    return text.replace("\\", "/")


def _normalize(text):
    return posixpath.normpath(text)


def canonical_path(raw):
    """Decode, unify separators and normalise one path."""
    if not isinstance(raw, str) or not raw:
        raise SandboxError("path must be text")
    if "\x00" in raw:
        raise SandboxError("path carries a null byte")
    text = _decode(raw)
    text = _unify(text)
    if "\x00" in text:
        raise SandboxError("path carries a null byte")
    if not text.startswith("/"):
        raise SandboxError("path must be absolute")
    return _normalize(text)


def parse_policy(text):
    """Parse the sandbox policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    roots = []
    execs = []
    hosts = []
    max_args = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword = parts[0]
        if keyword == "root":
            if len(parts) != 3:
                raise PolicyError("root needs a path and an access mode")
            try:
                root = canonical_path(parts[1])
            except SandboxError:
                raise PolicyError("root path is malformed")
            if parts[2] not in ACCESS:
                raise PolicyError("access mode is read, write or readwrite")
            if any(existing == root for existing, _ in roots):
                raise PolicyError("duplicate root line")
            roots.append((root, parts[2]))
            continue
        if keyword == "exec":
            if len(parts) != 2 or not COMMAND.match(parts[1]):
                raise PolicyError("exec needs one absolute path")
            if parts[1] in execs:
                raise PolicyError("duplicate exec line")
            execs.append(parts[1])
            continue
        if keyword == "host":
            if len(parts) != 2 or not HOST.match(parts[1]):
                raise PolicyError("host needs one lowercase name")
            if parts[1] in hosts:
                raise PolicyError("duplicate host line")
            hosts.append(parts[1])
            continue
        if keyword != "max_args":
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(parts) != 2:
            raise PolicyError("max_args takes one value")
        if max_args is not None:
            raise PolicyError("duplicate max_args line")
        if not parts[1].isdigit() or not 0 <= int(parts[1]) <= 16:
            raise PolicyError("max_args is out of range")
        max_args = int(parts[1])
    if not roots:
        raise PolicyError("policy needs at least one root")
    return Policy(
        roots=tuple(roots),
        execs=tuple(execs),
        hosts=tuple(hosts),
        max_args=8 if max_args is None else max_args,
    )


def _root_check(canonical, tool, policy):
    for root, granted in policy.roots:
        if root == "/" or canonical == root or canonical.startswith(root + "/"):
            if tool == "read" and granted in ("read", "readwrite"):
                return None
            if tool == "write" and granted in ("write", "readwrite"):
                return None
            return "root does not grant this access"
    return "path is outside the allowed roots"


def _exec_check(request, policy):
    if request.target not in policy.execs:
        return "executable is not allowed"
    if len(request.args) > policy.max_args:
        return "too many arguments"
    for arg in request.args:
        if any(char in SHELL_META for char in arg):
            return "argument carries a shell metacharacter"
    return None


def _fetch_check(target, policy):
    if not target.startswith("https://"):
        return "only https is allowed"
    authority = target[len("https://"):].split("/", 1)[0]
    if "@" in authority:
        return "userinfo is not allowed"
    host = authority.rsplit(":", 1)[0] if ":" in authority else authority
    if host not in policy.hosts:
        return "host is not allowed"
    return None


def evaluate(request, policy):
    """Evaluate one parsed request."""
    if not isinstance(request, Request):
        raise SandboxError("evaluate needs a request")
    if not isinstance(policy, Policy):
        raise SandboxError("evaluate needs a policy")
    if request.tool in ("read", "write"):
        try:
            canonical = canonical_path(request.target)
        except SandboxError as error:
            return Event(
                action="reject", tool=request.tool, target=request.target,
                reason=str(error),
            )
        problem = _root_check(canonical, request.tool, policy)
        if problem is not None:
            return Event(
                action="reject", tool=request.tool, target=canonical, reason=problem
            )
        return Event(action="accept", tool=request.tool, target=canonical)
    if request.tool == "exec":
        problem = _exec_check(request, policy)
        if problem is not None:
            return Event(
                action="reject", tool=request.tool, target=request.target,
                reason=problem,
            )
        return Event(action="accept", tool=request.tool, target=request.target)
    problem = _fetch_check(request.target, policy)
    if problem is not None:
        return Event(
            action="reject", tool=request.tool, target=request.target,
            reason=problem,
        )
    return Event(action="accept", tool=request.tool, target=request.target)


def run_requests(lines, policy):
    """Parse and evaluate a whole request stream."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    events = []
    accepted = 0
    rejected = 0
    for line in lines:
        try:
            request = parse_request(line)
        except SandboxError as error:
            token = line.split()[0] if isinstance(line, str) and line.split() else "?"
            event = Event(
                action="reject", tool=token,
                target=line if isinstance(line, str) else "",
                reason=str(error),
            )
        else:
            event = evaluate(request, policy_doc)
        events.append(event)
        if event.action == "accept":
            accepted += 1
        else:
            rejected += 1
    report = Report(
        events=tuple(events),
        accepted=accepted,
        rejected=rejected,
        verdict="blocked" if rejected else "clean",
    )
    return report


def encode_verdict(report):
    """Render the sandbox summary as one stable line."""
    return "verdict=%s accepted=%d rejected=%d" % (
        report.verdict, report.accepted, report.rejected
    )


def format_events(report):
    """Render each sandbox event as one line."""
    return "\n".join(
        "tool=%s target=%s action=%s reason=%s"
        % (event.tool, event.target, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Event",
    "Policy",
    "PolicyError",
    "Report",
    "Request",
    "SandboxError",
    "canonical_path",
    "encode_verdict",
    "evaluate",
    "format_events",
    "parse_policy",
    "parse_request",
    "run_requests",
]