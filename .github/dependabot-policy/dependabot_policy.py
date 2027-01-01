"""Validate dependency updates and publish a head verdict through a dedicated App."""

from __future__ import annotations

import argparse
import base64
import codecs
import http.client
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import zlib
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, quote

type Json = str | int | float | bool | list[Json] | dict[str, Json] | None
type Transport = Callable[[list[str], dict[str, Json] | None, bool], Json]
_transport: ContextVar[Transport | None] = ContextVar("policy_transport", default=None)
POLICY_CHECK = "Dependency update policy"
#: Not a GitHub conclusion: the verdict for a valid update that still needs an
#: approval. Its check stays in progress, which blocks a required check exactly
#: as a failure does, so a red check is left to mean a real problem.
WAITING = "waiting"
WAITING_TITLE = "Waiting for approval of this exact head"
COOLDOWN = timedelta(days=7)
COOLDOWN_TITLE = "Waiting for the security update cooldown"
PRODUCER_PATH = ".github/workflows/dependabot-eligibility.yml"
PRODUCER_JOB = "Inspect dependency update"
AUTOMATIC_JOB = "Automatic update candidate"
BOT = "dependabot[bot]"
#: GitHub's own committer. Dependabot's commits are created through GitHub and
#: signed by it, so a commit a writer signed with their own key is refused even
#: when it names Dependabot as its author.
WEB_FLOW = ("web-flow", 19864447)
#: The update types that merge without an approval.
AUTOMATIC_TYPES = frozenset(
    {"version-update:semver-patch", "version-update:semver-minor"}
)
#: The metadata block Dependabot appends to its commit message, matched as
#: dependabot/fetch-metadata matches it.
METADATA = re.compile(r"^-{3}\n(.*?)\n^\.{3}$", re.MULTILINE | re.DOTALL)
NUMERIC_VERSION = re.compile(r"v?(\d+(?:\.\d+)*)")
#: The commit subject Dependabot writes for one dependency declared as a range
#: with no locked version, after any configured prefix and before the directory
#: suffix it adds outside the root. dependabot/fetch-metadata reads versions
#: from it too, but this accepts only a floor or an exact pin.
REQUIREMENT_SUBJECT = re.compile(
    r"(?:.+ )?[Uu]pdate (\S+) requirement from (>=|==)(\S+) to (>=|==)(\S+)"
    r"(?: in /\S*)?"
)
EVENTS = {"pull_request", "pull_request_review", "merge_group"}
#: The team, in the repository's organization, whose approval completes an
#: update that is not automatic when the default branch's rules require no
#: team. Otherwise the teams those rules require decide; see required_teams.
APPROVER_TEAM = "main-approvers"
#: A read-only token for approver teams, minted apart from the publisher token
#: so that a missing Members grant can fail only an approved update.
TEAM_TOKEN = "APPROVER_TEAM_TOKEN"
WAITING_REASON = (
    "A current-head approval from the repository's approver team is required"
)
#: The conclusion of a reevaluation whose pull request closed while it ran. A
#: required check passes only as success, skipped or neutral, so a cancelled
#: check blocks the head as a failed one does, without reporting a problem.
CANCELLED = "cancelled"
CLOSED_REASON = "The pull request closed before its reevaluation finished"
#: Seconds to wait before each repeat of a GitHub API request that failed with a
#: server error or with no HTTP status at all, so a brief GitHub fault does not
#: block a head. A longer outage still fails closed. The script runs twice in
#: each handler job, so their sum per request stays far inside that job's
#: timeout-minutes.
RETRY_DELAYS = (2, 4, 8)
#: The status gh prints on stderr for an HTTP error, as in "gh: Not Found
#: (HTTP 404)". Only the number is ever reported, never the rest of stderr.
HTTP_STATUS = re.compile(r"\bHTTP (\d{3})\b")


class PolicyError(Exception):
    """Reject missing, stale, or unverifiable authority without approving a head."""


class Superseded(Exception):
    """The run's pull request merged or closed before the policy evaluated it.

    Not a PolicyError, because nothing is refused: a closed pull request cannot
    merge, and reopening one starts a new evaluation, so the event needs no
    verdict.
    """

    def __init__(self, numbers: list[int]) -> None:
        """Name the closed pull requests the run identified.

        Args:
            numbers: The run's pull requests, all of them closed.
        """
        listed = ", ".join(f"#{number}" for number in numbers)
        super().__init__(
            f"No verdict needed: pull request {listed} closed before evaluation"
        )


def mapping(value: Json) -> dict[str, Json]:
    """Return a JSON object, raising PolicyError for any other shape."""
    if not isinstance(value, dict):
        raise PolicyError("Expected a JSON object")
    return value


def text(value: Json) -> str:
    """Return a nonempty JSON string, or raise PolicyError."""
    if not isinstance(value, str) or not value:
        raise PolicyError("Expected a nonempty string")
    return value


def integer(value: Json) -> int:
    """Return a positive JSON integer, or raise PolicyError."""
    if type(value) is not int or value <= 0:
        raise PolicyError("Expected a positive integer")
    return value


@contextmanager
def use_transport(transport: Transport) -> Iterator[None]:
    """Route the current evaluation through a service-owned GitHub adapter.

    The adapter receives the fixed policy request, its payload and whether the
    request requires the separate members-read authority. A failure propagates
    without trying local credentials. Restore the prior transport on exit.
    """
    previous = _transport.set(transport)
    try:
        yield
    finally:
        _transport.reset(previous)


def gh(
    args: list[str], payload: dict[str, Json] | None = None, token: str | None = None
) -> Json:
    """Run a GitHub API command; raise PolicyError on transport or JSON errors.

    token, when given, replaces the process's GH_TOKEN for this request alone.
    A failure with a server error (5xx) or no HTTP status is repeated after each
    RETRY_DELAYS pause; any other status, rate limits included, fails at once.
    Every request here is safe to repeat: reads and the
    check-run PATCH are idempotent, and a check-run POST whose response was lost
    leaves one extra in-progress run, which the newer run supersedes exactly as
    check_update describes for a waiting run.
    """
    transport = _transport.get()
    if transport is not None:
        return transport(args, payload, token is not None)
    endpoint = args[0]
    attempts = len(RETRY_DELAYS) + 1
    for attempt in range(1, attempts + 1):
        result = subprocess.run(
            ["gh", "api", *args],
            input=json.dumps(payload) if payload is not None else None,
            capture_output=True,
            text=True,
            check=False,
            env=None if token is None else {**os.environ, "GH_TOKEN": token},
        )
        if not result.returncode:
            break
        status = http_status(result.stderr)
        failure = "no HTTP status" if status is None else f"HTTP {status}"
        if status is not None and status < 500:
            raise PolicyError(
                f"GitHub API request failed for {endpoint} ({failure}, not retried)"
            )
        if attempt == attempts:
            raise PolicyError(
                f"GitHub API request failed for {endpoint} "
                f"({failure}, after {attempts} attempts)"
            )
        delay = RETRY_DELAYS[attempt - 1]
        print(
            f"GitHub API request for {endpoint} failed ({failure}); "
            f"retrying in {delay}s (attempt {attempt + 1} of {attempts})",
            file=sys.stderr,
        )
        time.sleep(delay)
    try:
        if "--include" in args:
            headers, _, body = result.stdout.partition("\n\n")
            return {"items": json.loads(body), "after": _next_cursor(headers)}
        decoded: Json = json.loads(result.stdout)
        return decoded
    except json.JSONDecodeError as exc:
        raise PolicyError("GitHub returned invalid JSON") from exc


def _next_cursor(headers: str) -> str | None:
    """Extract only GitHub's opaque cursor. Never follow a response URL."""
    for line in headers.splitlines():
        key, _, value = line.partition(":")
        if key.lower() != "link":
            continue
        match = re.search(
            r'<https://api\.github\.com/advisories\?([^>]+)>;\s*rel="next"', value
        )
        if match:
            (cursor,) = parse_qs(match.group(1))["after"]
            return text(cursor)
    return None


def http_status(stderr: str) -> int | None:
    """Return the HTTP status gh reported last on stderr, or None for none."""
    found = HTTP_STATUS.findall(stderr)
    return int(found[-1]) if found else None


def entries(
    endpoint: str, key: str | None = None, token: str | None = None
) -> list[dict[str, Json]]:
    """Read every API page, raising PolicyError for malformed collections."""
    pages = gh([endpoint, "--paginate", "--slurp"], token=token)
    if not isinstance(pages, list):
        raise PolicyError("Expected API pages")
    result: list[dict[str, Json]] = []
    for page in pages:
        items = mapping(page).get(key) if key else page
        if not isinstance(items, list):
            raise PolicyError("Expected an API collection")
        result.extend(mapping(item) for item in items)
    return result


@dataclass(frozen=True)
class App:
    """The dedicated publisher identity pinned by the live required rule."""

    identifier: int
    slug: str
    client_id: str


@dataclass(frozen=True)
class Context:
    """A trusted run, its current anchor PR, and all PRs sharing the head."""

    repo: str
    run: dict[str, Json]
    pr: dict[str, Json]
    related: list[dict[str, Json]]
    branch: str

    @property
    def head(self) -> str:
        """Return the current, already validated head SHA."""
        return text(mapping(self.pr.get("head")).get("sha"))


@dataclass(frozen=True)
class Decision:
    """The global head verdict and the anchor PR's separate follow-up choices.

    conclusion is a GitHub check conclusion, or WAITING while a manual update
    needs approval or a cooldown. eligible enables auto-merge for a green
    update Dependabot opened in this repository, automatic or approved.
    review_required asks a human for the approval a valid manual update still
    lacks; it is raised only for a pull_request run so that a review event, such
    as a request for changes, never re-requests one.
    """

    number: int
    head: str
    eligible: bool
    conclusion: str
    reason: str
    review_required: bool = False
    cooldown_until: datetime | None = None


def configured_app() -> App:
    """Read the publisher configuration without relying on optional public fields."""
    try:
        expected = int(os.environ["POLICY_APP_ID"])
        slug = os.environ["POLICY_APP_SLUG"]
        client = os.environ["POLICY_APP_CLIENT_ID"]
    except (KeyError, ValueError) as exc:
        raise PolicyError("The dedicated policy App is not configured") from exc
    if (
        expected <= 0
        or expected == 15368
        or slug == "github-actions"
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug)
    ):
        raise PolicyError("Invalid policy App identity")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", client):
        raise PolicyError("Invalid App client ID")
    return App(expected, slug, client)


def run_head(run: dict[str, Json]) -> str:
    """Return a trusted run's commit SHA, or raise PolicyError for invalid data."""
    sha = text(run.get("head_sha"))
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise PolicyError("Invalid run head")
    return sha


def required_check_present(rules: object, app_id: int) -> bool:
    """Validate the shared native-rule contract for provisioning and publishing."""
    if not isinstance(rules, list):
        raise PolicyError("Expected effective branch rules")
    for value in rules:
        if not isinstance(value, dict):
            raise PolicyError("Expected an effective branch rule")
        rule = value
        if rule.get("type") != "required_status_checks":
            continue
        parameters = rule.get("parameters")
        if not isinstance(parameters, dict):
            raise PolicyError("Expected required-check parameters")
        if parameters.get("strict_required_status_checks_policy") is not True:
            continue
        checks = parameters.get("required_status_checks")
        if not isinstance(checks, list):
            raise PolicyError("Expected required checks")
        if any(
            isinstance(check, dict)
            and check.get("context") == POLICY_CHECK
            and check.get("integration_id") == app_id
            for check in checks
        ):
            return True
    return False


def require_live_rule(repo: str, branch: str, app: App) -> None:
    """Require the shared branch contract before accepting publisher credentials."""
    if required_check_present(
        gh([f"repos/{repo}/rules/branches/{branch}"]), app.identifier
    ):
        return
    raise PolicyError(
        "The dedicated App's head check is not required on the live branch"
    )


def validate_origin(repo: str, run_id: int) -> dict[str, Json]:
    """Return a live, expected producer run; raise PolicyError on mismatch."""
    run = mapping(gh([f"repos/{repo}/actions/runs/{run_id}"]))
    workflow = mapping(
        gh([f"repos/{repo}/actions/workflows/dependabot-eligibility.yml"])
    )
    if (
        run.get("id") != run_id
        or run.get("workflow_id") != integer(workflow.get("id"))
        or workflow.get("path") != PRODUCER_PATH
        or run.get("event") not in EVENTS
        or run.get("status") != "completed"
        or mapping(run.get("repository")).get("full_name") != repo
    ):
        raise PolicyError("The run is not from the expected repository workflow")
    return run


def matching_pr(repo: str, pr: dict[str, Json], head: str, branch: str) -> bool:
    """Return whether trusted GitHub PR data targets this branch at this head."""
    return (
        mapping(pr.get("base")).get("ref") == branch
        and mapping(mapping(pr.get("base")).get("repo")).get("full_name") == repo
        and mapping(pr.get("head")).get("sha") == head
    )


def from_source(pr: dict[str, Json], state: str, source: str, ref: str) -> bool:
    """Return whether a PR in this state comes from the run's repository and branch.

    The state is compared first, so a PR in another state is never read further:
    a closed fork PR whose repository was deleted has no head repository.
    """
    return (
        pr.get("state") == state
        and mapping(pr.get("head")).get("ref") == ref
        and mapping(mapping(pr.get("head")).get("repo")).get("full_name") == source
    )


def closed_from_source(repo: str, run: dict[str, Json], branch: str) -> list[int]:
    """Return the closed PRs that proposed the run's head from its source branch.

    Closed PRs are listed by the run's head branch: GitHub's commit association
    lists a merged PR but omits one closed without merging.
    """
    sha = run_head(run)
    source_repo = text(mapping(run.get("head_repository")).get("full_name"))
    source_branch = text(run.get("head_branch"))
    label = quote(f"{source_repo.split('/')[0]}:{source_branch}", safe="")
    numbers = [
        integer(summary.get("number"))
        for summary in entries(
            f"repos/{repo}/pulls?state=closed&head={label}&per_page=100"
        )
        if matching_pr(repo, summary, sha, branch)
    ]
    closed: list[int] = []
    for number in sorted(numbers):
        pr = mapping(gh([f"repos/{repo}/pulls/{number}"]))
        if matching_pr(repo, pr, sha, branch) and from_source(
            pr, "closed", source_repo, source_branch
        ):
            closed.append(number)
    return closed


def load_context(repo: str, run: dict[str, Json], branch: str) -> Context:
    """Resolve same-repository and fork PRs from live GitHub data, or reject.

    Raises:
        Superseded: No open PR is left, and the run's own PR merged or closed.
        PolicyError: The run identifies no current PR head, or more than one.
    """
    sha = run_head(run)
    source_repo = text(mapping(run.get("head_repository")).get("full_name"))
    source_branch = text(run.get("head_branch"))
    numbers = {
        integer(summary.get("number"))
        for summary in entries(f"repos/{repo}/commits/{sha}/pulls?per_page=100")
    }
    # GitHub's commit association index can omit open PRs from forks.
    numbers.update(
        integer(pr.get("number"))
        for pr in entries(f"repos/{repo}/pulls?state=open&per_page=100")
        if matching_pr(repo, pr, sha, branch)
    )
    related: list[dict[str, Json]] = []
    for number in sorted(numbers):
        pr = mapping(gh([f"repos/{repo}/pulls/{number}"]))
        if matching_pr(repo, pr, sha, branch):
            related.append(pr)
    candidates = [
        pr for pr in related if from_source(pr, "open", source_repo, source_branch)
    ]
    associations = run.get("pull_requests")
    if not isinstance(associations, list):
        raise PolicyError("Missing run PR associations")
    anchors = {integer(mapping(value).get("number")) for value in associations}
    if anchors:
        candidates = [pr for pr in candidates if integer(pr.get("number")) in anchors]
    if not candidates:
        # An approval can put a PR into the merge queue, which may merge it
        # before this run starts, and Dependabot closes a PR it supersedes.
        # Only a positive match ends quietly; a moved head or a PR that cannot
        # be found stays a refusal below.
        closed = [
            number
            for number in closed_from_source(repo, run, branch)
            if not anchors or number in anchors
        ]
        if closed:
            raise Superseded(closed)
    if len(candidates) != 1:
        raise PolicyError("The run no longer identifies one current PR head")
    author = mapping(candidates[0].get("user"))
    text(author.get("login"))
    integer(author.get("id"))
    return Context(repo, run, candidates[0], related, branch)


def metadata_run_matches(
    run: dict[str, Json], context: Context, pr: dict[str, Json]
) -> bool:
    """Accept metadata only from a pull_request run for this exact PR and head.

    The run must have been started by Dependabot itself, which a push of the
    head by anyone else never produces.
    """
    associations = run.get("pull_requests")
    actor = run.get("actor")
    if not isinstance(associations, list) or not isinstance(actor, dict):
        return False
    head = mapping(pr.get("head"))
    return (
        actor.get("login") == BOT
        and run.get("head_sha") == context.head
        and run.get("head_branch") == head.get("ref")
        and mapping(run.get("head_repository")).get("full_name")
        == mapping(head.get("repo")).get("full_name")
        and mapping(run.get("repository")).get("full_name") == context.repo
        and run.get("workflow_id") == context.run.get("workflow_id")
        and run.get("event") == "pull_request"
        and run.get("status") == "completed"
        and any(
            mapping(associated).get("number") == pr.get("number")
            for associated in associations
        )
    )


def metadata_entries(message: str) -> list[dict[str, str]] | None:
    """Parse Dependabot's metadata block, or return None for anything unexpected."""
    blocks = METADATA.findall(message)
    if len(blocks) != 1:
        return None
    lines = blocks[0].split("\n")
    if lines[0] != "updated-dependencies:":
        return None
    found: list[dict[str, str]] = []
    for line in lines[1:]:
        if line.startswith("- "):
            found.append({})
            line = f"  {line[2:]}"
        field = re.fullmatch(r"  ([a-z-]+): (\S.*)", line)
        if not found or field is None or field[1] in found[-1]:
            return None
        found[-1][field[1]] = field[2]
    return found or None


def requirement_versions(message: str, name: str | None) -> list[tuple[str, str]]:
    """Read the versions from the subject of a requirement update.

    Dependabot titles an update to a dependency that has no locked version
    "update NAME requirement from OLD to NEW" and gives it no update-type. Only
    a floor (>=) or an exact pin (==) kept on both sides states versions here.
    Any other range, such as ~=, ^ or one with an upper bound, and a subject
    Dependabot shortened by dropping its versions, states none.

    Args:
        message: The full commit message.
        name: The dependency-name of the single metadata entry.

    Returns:
        One (old, new) version pair, or an empty list.
    """
    subject = REQUIREMENT_SUBJECT.fullmatch(message.split("\n", 1)[0])
    if subject is None or subject[1] != name or subject[2] != subject[4]:
        return []
    return [(subject[3], subject[5])]


def _versions(
    message: str, entry: dict[str, str], single: bool
) -> tuple[str, str] | None:
    name = entry.get("dependency-name")
    stated = [
        (before, after)
        for named, before, after in re.findall(
            r"^Updates `(\S+)` from (\S+) to (\S+)$", message, re.MULTILINE
        )
        if named == name
    ]
    if single and name:
        escaped = re.escape(name)
        stated += re.findall(
            rf"^Bumps (?:\[{escaped}\]\(\S+\)|{escaped}) from (\S+) to (\S+)\.$",
            message,
            re.MULTILINE,
        )
        stated += requirement_versions(message, name)
    if len(stated) != 1:
        return None
    before, after = stated[0]
    old = NUMERIC_VERSION.fullmatch(before)
    new = NUMERIC_VERSION.fullmatch(after)
    if (
        old is None
        or new is None
        or entry.get("dependency-version") not in {after, new[1]}
    ):
        return None
    return old[1], new[1]


def derived_type(message: str, entry: dict[str, str], single: bool) -> str:
    """Return the size of an untyped numeric increase, or an empty string."""
    versions = _versions(message, entry, single)
    if not versions:
        return ""
    previous, current = (tuple(map(int, v.split("."))) for v in versions)
    if current <= previous:
        return ""
    if current[0] != previous[0]:
        return "version-update:semver-major"
    if len(previous) < 2 or len(current) < 2 or current[1] != previous[1]:
        return "version-update:semver-minor"
    return "version-update:semver-patch"


def metadata_grade(message: str) -> str:
    """Grade version size only. Security evidence is checked separately."""
    found = metadata_entries(message)
    if found is None:
        return "manual"
    for entry in found:
        kind = entry.get("update-type") or derived_type(message, entry, len(found) == 1)
        if kind not in AUTOMATIC_TYPES:
            return "manual"
    return "automatic"


_RELEASE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
_PACKAGE = re.compile(r"(?:@[\w-][\w.-]*/)?[\w-][\w.-]*", re.ASCII)


def affected_since(interval: str, fixed: str) -> str | None:
    """Return the lower bound of a plain affected interval ending at this fix."""
    match = re.fullmatch(r"(?:>= ([\d.]+),? )?(<=?) ([\d.]+)", interval)
    if not match:
        return None
    start, op, end = match.groups()
    lower = start or "0.0.0"
    if not all(_RELEASE.fullmatch(v) for v in (lower, end, fixed)):
        return None
    major, minor, patch = map(int, end.split("."))
    if (major, minor, patch + (op == "<=")) != tuple(map(int, fixed.split("."))):
        return None
    return lower


def _advisories(ecosystem: str, name: str, version: str) -> list[Json]:
    target = quote(f"{name}@{version}", safe="")
    rows = gh(
        [
            f"advisories?type=reviewed&ecosystem={ecosystem}"
            f"&affects={target}&per_page=100"
        ]
    )
    if not isinstance(rows, list) or len(rows) >= 100:
        raise PolicyError("Incomplete advisory evidence")
    return rows


def _package_name(ecosystem: str, name: str) -> str:
    """Use PyPA name equivalence only for Python distributions."""
    if ecosystem == "pip":
        if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?", name):
            raise PolicyError("Invalid Python distribution name")
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def verified_fix(ecosystem: str, name: str, before: str, after: str) -> str | None:
    """Return the reviewed GHSA proving a fix, or None for inconclusive evidence.

    GitHub evaluates each ecosystem's affected ranges against the exact old
    and proposed versions. A package match alone cannot authorize a bypass.
    """
    if (
        ecosystem not in {"npm", "pip"}
        or len(name) > 214
        or not _PACKAGE.fullmatch(name)
        or not _RELEASE.fullmatch(before)
        or not _RELEASE.fullmatch(after)
        or tuple(map(int, before.split("."))) >= tuple(map(int, after.split(".")))
    ):
        return None
    try:
        name = _package_name(ecosystem, name)
        for row in _advisories(ecosystem, name, before):
            advisory = mapping(row)
            identifier = text(advisory.get("ghsa_id"))
            affected = advisory.get("vulnerabilities")
            if (
                advisory.get("type") != "reviewed"
                or advisory["withdrawn_at"] is not None
                or not re.fullmatch(r"GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}", identifier)
                or not isinstance(affected, list)
            ):
                continue
            for item in affected:
                vulnerability = mapping(item)
                package = mapping(vulnerability.get("package"))
                if (
                    package.get("ecosystem") != ecosystem
                    or _package_name(ecosystem, text(package.get("name"))) != name
                    or vulnerability.get("first_patched_version") != after
                ):
                    continue
                lower = affected_since(
                    text(vulnerability.get("vulnerable_version_range")), after
                )
                if lower and tuple(map(int, lower.split("."))) <= tuple(
                    map(int, before.split("."))
                ):
                    # Never exempt a target itself listed as vulnerable.
                    if not _advisories(ecosystem, name, after):
                        return identifier
                    return None
    except PolicyError, OSError, KeyError, ValueError, subprocess.SubprocessError:
        return None
    return None


def _instant(value: Json) -> datetime:
    timestamp = datetime.fromisoformat(text(value))
    if timestamp.utcoffset() is None:
        raise ValueError("Missing time zone")
    return timestamp.astimezone(UTC)


@contextmanager
def _registry_response(
    host: str, path: str, headers: dict[str, str]
) -> Iterator[http.client.HTTPResponse]:
    """Read over HTTPS without credentials or redirects."""
    connection = http.client.HTTPSConnection(host, timeout=8)
    try:
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            if response.status != 200:
                raise PolicyError("Registry metadata unavailable")
            yield response
    finally:
        connection.close()


def unique_object(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    """Decode JSON field pairs, raising ValueError on ambiguous evidence."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def _registry(host: str, path: str) -> dict[str, Json]:
    with _registry_response(host, path, {"Accept": "application/json"}) as response:
        limit = 16 * 2**20
        data = response.read(limit + 1)
        if len(data) > limit:
            raise PolicyError("Registry metadata too large")
        return mapping(json.loads(data, object_pairs_hook=unique_object))


_REGISTRY_ERRORS = (
    PolicyError,
    OSError,
    http.client.HTTPException,
    ValueError,
    KeyError,
    OverflowError,
    RecursionError,
    subprocess.SubprocessError,
    zlib.error,
)


type PyPIArtifact = tuple[str, str, str]
type PyPIFiles = dict[tuple[str, str], set[PyPIArtifact]]


def _pypi_artifacts(package: dict[str, Json]) -> set[PyPIArtifact]:
    """Collect every locked (file type, public URL, SHA-256) for a release."""
    if package.get("source") != {"registry": "https://pypi.org/simple"}:
        raise PolicyError("Unverified PyPI source")
    wheels = package.get("wheels", [])
    if not isinstance(wheels, list):
        raise PolicyError("Invalid wheel inventory")
    files = [("bdist_wheel", wheel) for wheel in wheels]
    if "sdist" in package:
        files.append(("sdist", package["sdist"]))
    if not files:
        raise PolicyError("Missing PyPI artifacts")
    artifacts: set[PyPIArtifact] = set()
    for kind, file in files:
        url = text(mapping(file).get("url"))
        digest = text(mapping(file).get("hash"))
        if not url.startswith("https://files.pythonhosted.org/packages/") or not (
            re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        ):
            raise PolicyError("Unverified PyPI artifact")
        artifacts.add((kind, url, digest.removeprefix("sha256:")))
    return artifacts


_INDEX_LIMIT = 128 * 2**20
_INDEX_CHUNK = 64 * 2**10


def _index_chunks(response: http.client.HTTPResponse) -> Iterator[str]:
    """Bound both wire and decoded bytes, including highly compressed indexes."""
    encoding = response.getheader("Content-Encoding", "identity")
    if encoding not in ("identity", "gzip"):
        raise PolicyError("Unsupported index encoding")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else None
    decoder = codecs.getincrementaldecoder("utf-8")()
    received = decoded = 0
    while data := response.read(_INDEX_CHUNK):
        received += len(data)
        if received > _INDEX_LIMIT:
            raise PolicyError("PyPI index too large")
        while data:
            if inflater is None:
                block, data = data, b""
            else:
                block = inflater.decompress(data, _INDEX_CHUNK)
                if inflater.unused_data:
                    raise PolicyError("Trailing gzip data")
                data = inflater.unconsumed_tail
            decoded += len(block)
            if decoded > _INDEX_LIMIT:
                raise PolicyError("Decoded PyPI index too large")
            yield decoder.decode(block)
    if inflater is not None and not inflater.eof:
        raise PolicyError("Truncated PyPI index")
    yield decoder.decode(b"", final=True)


def _index_entries(chunks: Iterator[str]) -> Iterator[tuple[str, Json]]:
    """Stream the Simple API's top-level arrays one JSON record at a time."""
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    buffer = ""
    pos = 0

    def more() -> bool:
        nonlocal buffer, pos
        if len(buffer) - pos > 4 * _INDEX_CHUNK:
            raise PolicyError("Oversized PyPI index record")
        chunk = next(chunks, None)
        if chunk is None:
            return False
        buffer = buffer[pos:] + chunk
        pos = 0
        return True

    def peek() -> str:
        nonlocal pos
        while True:
            while pos < len(buffer) and buffer[pos] in " \t\r\n":
                pos += 1
            if pos < len(buffer):
                return buffer[pos]
            if not more():
                return ""

    def take(token: str) -> None:
        nonlocal pos
        if peek() != token:
            raise PolicyError("Malformed PyPI index")
        pos += 1

    def record() -> Json:
        nonlocal pos
        peek()
        while True:
            try:
                value, end = decoder.raw_decode(buffer, pos)
            except json.JSONDecodeError:
                if more():
                    continue
                raise
            # raw_decode accepts a numeric prefix even when an integer,
            # fraction or exponent continues in the next chunk. Keep pos
            # at the start of the number until its delimiter is present.
            if type(value) in (int, float) and (
                end == len(buffer) or buffer[end] not in " \t\r\n,]}"
            ):
                if more():
                    continue
                raise PolicyError("Invalid number in PyPI index")
            pos = end
            result: Json = value
            return result

    take("{")
    fields: set[str] = set()
    while True:
        key = text(record())
        if key in fields or len(fields) >= 64:
            raise PolicyError("Ambiguous PyPI index")
        fields.add(key)
        take(":")
        if key in {"projects", "files", "versions"}:
            take("[")
            if peek() != "]":
                while True:
                    item = record()
                    if key != "files":
                        yield key, item
                    if peek() == "]":
                        break
                    take(",")
            take("]")
        else:
            yield key, record()
        if peek() == "}":
            break
        take(",")
    take("}")
    if peek():
        raise PolicyError("Trailing PyPI index data")


def _pypi_index(wanted: set[str], project: str | None = None) -> set[str]:
    """Return only requested names or versions found in an independent index."""
    path = "/simple/" if project is None else f"/simple/{quote(project, safe='')}/"
    headers = {
        "Accept": "application/vnd.pypi.simple.v1+json",
        "Accept-Encoding": "gzip",
    }
    matches: set[str] = set()
    identity = None
    with _registry_response("pypi.org", path, headers) as response:
        for key, item in _index_entries(_index_chunks(response)):
            if project is None and key == "projects":
                name = _package_name("pip", text(mapping(item)["name"]))
                if name in wanted:
                    matches.add(name)
            elif project is not None and key == "versions" and text(item) in wanted:
                matches.add(text(item))
            elif key == "name":
                identity = _package_name("pip", text(item))
    if identity != project:
        raise PolicyError("Inconsistent PyPI index")
    return matches


def _pypi_uploads(artifacts: PyPIFiles) -> dict[tuple[str, str], datetime]:
    """Prove all names and versions public before sending version-specific requests."""
    if not artifacts:
        return {}
    required: dict[str, set[str]] = {}
    for name, version in artifacts:
        required.setdefault(name, set()).add(version)
    unknown = set(required)
    try:
        for public in _public_names("pip"):
            unknown.discard(public)
            if not unknown:
                break
    except _REGISTRY_ERRORS:
        # The public project directory is independent of advisory availability.
        unknown = set(required)
    if unknown and _pypi_index(unknown) != unknown:
        raise PolicyError("Unverified Python distribution name")

    for name, versions in required.items():
        if _pypi_index(versions, name) != versions:
            raise PolicyError("Unverified public PyPI version")

    return {
        (name, version): _pypi_published(name, version, files)
        for (name, version), files in artifacts.items()
    }


def _pypi_published(name: str, version: str, locked: set[PyPIArtifact]) -> datetime:
    """Authenticate the locked files against this exact release before using its age."""
    registry = _registry("pypi.org", f"/pypi/{quote(name, safe='')}/{version}/json")
    info = mapping(registry["info"])
    files = registry["urls"]
    if (
        _package_name("pip", text(info["name"])) != _package_name("pip", name)
        or info["version"] != version
        or not isinstance(files, list)
        or not locked
    ):
        raise PolicyError("Missing or inconsistent PyPI release")
    public = {
        (
            text(mapping(f)["packagetype"]),
            text(mapping(f)["url"]),
            text(mapping(mapping(f)["digests"])["sha256"]),
        )
        for f in files
    }
    if not locked <= public:
        raise PolicyError("PyPI artifact mismatch")
    return max(_instant(mapping(f)["upload_time_iso_8601"]) for f in files)


def npm_tarball(name: str, version: str) -> str:
    """Return the public npm tarball URL for a package and version."""
    return (
        f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    )


def _public_names(ecosystem: str) -> Iterator[str]:
    """Discover public names without sending a repository name or version."""
    endpoint = (
        f"advisories?type=reviewed&ecosystem={ecosystem}&per_page=100&sort=published"
    )
    # Only positive matches count. An older name outside the scan stays private.
    cursor = ""
    for _ in range(10):
        response = mapping(gh([endpoint + cursor, "--include"]))
        page = response["items"]
        if not isinstance(page, list) or len(page) > 100:
            return
        for row in page:
            advisory = mapping(row)
            items = advisory.get("vulnerabilities")
            if (
                advisory.get("type") != "reviewed"
                or advisory["withdrawn_at"] is not None
                or not isinstance(items, list)
            ):
                continue
            for item in items:
                package = mapping(mapping(item)["package"])
                if package.get("ecosystem") == ecosystem:
                    yield _package_name(ecosystem, text(package["name"]))
        if response.get("after") is None:
            return
        cursor = "&after=" + quote(text(response["after"]), safe="")


@dataclass(frozen=True)
class NpmRelease:
    """Only the authenticated public digest and clock for this release."""

    integrity: str
    published: datetime | None


def _npm_metadata(name: str) -> dict[str, NpmRelease]:
    # Fetch by public name alone. Neither the version nor the locked digest
    # leaves the runner until the artifact has been identified locally.
    data = _registry("registry.npmjs.org", "/" + quote(name, safe=""))
    if data.get("name") != name:
        return {}
    times = mapping(data.get("time", {}))
    releases = {}
    for version, entry in mapping(data["versions"]).items():
        if not _RELEASE.fullmatch(version) or not isinstance(entry, dict):
            continue
        dist = entry.get("dist")
        if (
            entry.get("name") != name
            or entry.get("version") != version
            or not isinstance(dist, dict)
            or dist.get("tarball") != npm_tarball(name, version)
        ):
            continue
        integrity = dist.get("integrity")
        if not isinstance(integrity, str) or not re.fullmatch(
            r"sha512-[A-Za-z0-9+/]{85}[AQgw]==", integrity
        ):
            continue
        try:
            published = _instant(times.get(version))
        except PolicyError, ValueError, OverflowError:
            published = None
        releases[version] = NpmRelease(integrity, published)
    return releases


class NpmRegistry:
    """Share public name discovery and digest checks within one evaluation."""

    def __init__(self) -> None:
        # The report already checks this public vendor's bundle by fixed name.
        self._public = {"aws-cdk-lib"}
        self._names = _public_names("npm")
        self._packages: dict[str, dict[str, NpmRelease]] = {}

    def releases(self, name: str) -> dict[str, NpmRelease]:
        """Allow only independently public names, irrespective of npmrc settings."""
        if name not in self._packages:
            try:
                if name not in self._public:
                    for public in self._names:
                        self._public.add(public)
                        if name == public:
                            break
                    else:
                        return {}
                self._packages[name] = _npm_metadata(name)
            except _REGISTRY_ERRORS:
                return {}
        return self._packages[name]


def npm_lock_path(directory: str, listing: object) -> str:
    """Resolve npm precedence from a complete directory at one revision."""
    if not isinstance(listing, list) or len(listing) >= 1000:
        raise ValueError("Incomplete directory listing")
    files: dict[str, object] = {}
    for item in listing:
        if not isinstance(item, dict):
            raise ValueError("Invalid directory entry")
        path = item.get("path")
        if (
            not isinstance(path, str)
            or path.rpartition("/")[0] != directory
            or path in files
        ):
            raise ValueError("Unexpected directory entry")
        files[path] = item.get("type")
    prefix = directory + "/" if directory else ""
    shrinkwrap = prefix + "npm-shrinkwrap.json"
    lock = shrinkwrap if shrinkwrap in files else prefix + "package-lock.json"
    if files.get(lock) != "file":
        raise ValueError("No verifiable npm lockfile")
    return lock


type ReleaseChange = tuple[str, str, str]
type NpmDigests = dict[tuple[str, str], str]


def _lock_contents(repo: str, path: str, sha: str) -> str:
    """Read a complete lockfile at an immutable revision, never a patch fragment."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise PolicyError("Invalid revision")
    file = mapping(gh([f"repos/{repo}/contents/{quote(path)}?ref={sha}"]))
    if (
        file.get("type") != "file"
        or file.get("path") != path
        or file.get("encoding") != "base64"
        or integer(file.get("size")) > 2**20
    ):
        raise PolicyError("Unavailable lockfile")
    data = base64.b64decode(text(file.get("content")).replace("\n", ""), validate=True)
    if len(data) != file["size"]:
        raise PolicyError("Incomplete lockfile")
    return data.decode("utf-8")


def _same_npm_installation(
    installed: str, package: Mapping[str, object], legacy: Mapping[str, object]
) -> bool:
    """Compare an npm installation with its v2 legacy artifact and flags."""
    name = package.get("name", installed)
    version = package.get("version")
    if (
        not isinstance(name, str)
        or not _PACKAGE.fullmatch(name)
        or not isinstance(version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.+-]+)?", version)
        or package.get("link")
        or legacy.get("link")
        or legacy.get("name", name) != name
    ):
        return False
    # npm records an alias's target in the legacy version specifier.
    expected = version if name == installed else f"npm:{name}@{version}"
    if legacy.get("version") != expected:
        return False
    for field in ("resolved", "integrity"):
        if field in package or field in legacy:
            value = package.get(field)
            if not isinstance(value, str) or not value or value != legacy.get(field):
                return False
    for flag in ("dev", "optional", "devOptional", "inBundle"):
        legacy_flag = "bundled" if flag == "inBundle" else flag
        flag_value = package.get(flag, False)
        if (
            type(flag_value) is not bool
            or legacy.get(legacy_flag, False) is not flag_value
        ):
            return False
    # The legacy requirements can reflect overrides while packages retains
    # the original ranges. Compare names here and actual releases by path.
    required = package.get("dependencies", {})
    optional = package.get("optionalDependencies", {})
    requires = legacy.get("requires", {})
    return (
        isinstance(required, dict)
        and isinstance(optional, dict)
        and isinstance(requires, dict)
        and requires.keys() == required.keys() | optional.keys()
    )


def supported_npm_lock(lock: Mapping[str, object]) -> bool:
    """Require a single v3 tree or matching v2 installations at every path."""
    version = lock.get("lockfileVersion")
    packages = lock.get("packages")
    if type(version) is not int or not isinstance(packages, dict):
        return False
    if version == 3:
        return "dependencies" not in lock
    if version != 2:
        return False

    # The root project has no corresponding legacy dependency. Match the
    # installed paths, since the same name can occur at several versions.
    remaining = set(packages) - {""}
    pending = [("", lock.get("dependencies"))]
    while pending:
        prefix, children = pending.pop()
        if not isinstance(children, dict):
            return False
        for name, legacy in children.items():
            if not isinstance(name, str) or not _PACKAGE.fullmatch(name):
                return False
            path = f"{prefix}node_modules/{name}"
            package = packages.get(path)
            if (
                path not in remaining
                or not isinstance(package, dict)
                or not isinstance(legacy, dict)
                or not _same_npm_installation(name, package, legacy)
            ):
                return False
            remaining.remove(path)
            if "dependencies" in legacy:
                pending.append((path + "/", legacy["dependencies"]))
    return not remaining


def _locked_packages(ecosystem: str, data: str) -> dict[str, dict[str, Json]]:
    """Index npm installations by path and unambiguous uv releases by name."""
    if ecosystem == "npm":
        lock = mapping(json.loads(data, object_pairs_hook=unique_object))
        if not supported_npm_lock(lock):
            raise PolicyError("Unsupported npm lockfile")
        return {k: mapping(v) for k, v in mapping(lock.get("packages")).items()}

    entries = tomllib.loads(data).get("package")
    if not isinstance(entries, list):
        raise PolicyError("Missing uv packages")
    packages: dict[str, dict[str, Json]] = {}
    for item in entries:
        package = mapping(item)
        name = _package_name("pip", text(package.get("name")))
        if name in packages:
            raise PolicyError("Ambiguous uv release")
        packages[name] = package
    return packages


def _locked_release(
    ecosystem: str, key: str, package: dict[str, Json]
) -> tuple[str, str]:
    """Read the claimed identity before verifying each artifact separately."""
    version = text(package.get("version"))
    if ecosystem == "npm":
        prefix, marker, installed = key.rpartition("node_modules/")
        name = text(package.get("name", installed))
        if (
            not marker
            or (prefix and not prefix.endswith("/"))
            or package.get("link")
            or package.get("inBundle")
            or package.get("resolved") != npm_tarball(name, version)
        ):
            raise PolicyError("Unverified npm release")
        return name, version
    if not _RELEASE.fullmatch(version):
        raise PolicyError("Unsupported PyPI version")
    return key, version


def _lock_changes(
    repo: str, commit: dict[str, Json], ecosystem: str
) -> tuple[set[ReleaseChange], NpmDigests, PyPIFiles]:
    """Require public before/after evidence for every changed or added release."""
    files, parents = commit.get("files"), commit.get("parents")
    if (
        not isinstance(files, list)
        or not 0 < len(files) <= 20
        or not isinstance(parents, list)
        or len(parents) != 1
    ):
        raise PolicyError("Incomplete or oversized change")
    base, head = text(mapping(parents[0]).get("sha")), text(commit.get("sha"))
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise PolicyError("Invalid lockfile revisions")
    if ecosystem == "npm":
        locks, manifest = {"package-lock.json", "npm-shrinkwrap.json"}, "package.json"
        fields: tuple[str, ...] = (
            "name",
            "version",
            "resolved",
            "integrity",
            "link",
            "inBundle",
        )
    else:
        locks, manifest = {"uv.lock"}, "pyproject.toml"
        fields = ("name", "version", "source", "sdist", "wheels")
    changes: set[ReleaseChange] = set()
    digests: NpmDigests = {}
    artifacts: PyPIFiles = {}
    manifests: set[str] = set()
    directories: set[str] = set()
    for item in files:
        file = mapping(item)
        path = text(file.get("filename"))
        directory, _, filename = path.rpartition("/")
        if file.get("status") != "modified":
            raise PolicyError("Unrecognized file change")
        if filename == manifest:
            manifests.add(directory)
            continue
        if filename not in locks or directory in directories:
            raise PolicyError("Unknown or ambiguous lockfile change")
        directories.add(directory)
        if ecosystem == "npm":
            for sha in (base, head):
                listing = gh([f"repos/{repo}/contents/{quote(directory)}?ref={sha}"])
                if npm_lock_path(directory, listing) != path:
                    raise PolicyError("Change to a shadowed npm lockfile")
        before = _locked_packages(ecosystem, _lock_contents(repo, path, base))
        after = _locked_packages(ecosystem, _lock_contents(repo, path, head))
        for key, current in after.items():
            previous = before.get(key)
            if previous is None:
                raise PolicyError("Added release has no prior version to verify")
            if all(previous.get(f) == current.get(f) for f in fields):
                continue
            name, old = _locked_release(ecosystem, key, previous)
            target, new = _locked_release(ecosystem, key, current)
            if name != target or old == new:
                raise PolicyError("Unverified release change")
            for version, package in ((old, previous), (new, current)):
                if ecosystem == "npm":
                    digest = text(package.get("integrity"))
                    if digests.setdefault((name, version), digest) != digest:
                        raise PolicyError("Inconsistent npm integrity")
                else:
                    artifacts.setdefault((name, version), set()).update(
                        _pypi_artifacts(package)
                    )
            changes.add((name, old, new))
    if not manifests <= directories:
        raise PolicyError("Manifest change without a corresponding lockfile")
    return changes, digests, artifacts


def _ecosystem(bots: list[dict[str, Json]]) -> str:
    refs = {text(mapping(pr["head"])["ref"]) for pr in bots}
    if len(refs) != 1:
        return ""
    parts = refs.pop().split("/", 2)
    if len(parts) != 3 or parts[0] != "dependabot":
        return ""
    # Only these lockfile formats establish an advisory registry's identity.
    return {"npm_and_yarn": "npm", "uv": "pip", "pip": "pip"}.get(parts[1], "")


def _security_hold(
    repo: str, commit: dict[str, Json], bots: list[dict[str, Json]]
) -> datetime | None:
    """Return the last unconfirmed release's deadline, including expired holds."""
    signed = mapping(commit["commit"])
    message = text(signed["message"])
    found = metadata_entries(message)
    routine = AUTOMATIC_TYPES | {"version-update:semver-major"}
    if found and (
        all(entry.get("update-type") in routine for entry in found)
        or (
            len(found) == 1
            and requirement_versions(message, found[0].get("dependency-name"))
        )
    ):
        return None

    # Only the verified GitHub committer timestamp is an upper bound on the
    # release date when a public registry cannot be queried safely.
    deadline = _instant(mapping(signed["committer"])["date"]) + COOLDOWN
    ecosystem = _ecosystem(bots)
    if not ecosystem or not found or len(found) > 10:
        return deadline

    # Prove the complete inventory before disclosing any names or versions to
    # public services. A matching tarball elsewhere in a diff is insufficient.
    releases: dict[ReleaseChange, bool] = {}
    try:
        for entry in found:
            name = _package_name(ecosystem, entry.get("dependency-name", ""))
            versions = _versions(message, entry, len(found) == 1)
            if not versions or not _PACKAGE.fullmatch(name) or len(name) > 214:
                return deadline
            releases[(name, *versions)] = not entry.get("update-type")
        changes, digests, artifacts = _lock_changes(repo, commit, ecosystem)
        if len(releases) != len(found) or releases.keys() != changes:
            return deadline
        uploads = _pypi_uploads(artifacts)
    except _REGISTRY_ERRORS:
        return deadline

    registry = NpmRegistry()
    for (name, version), digest in digests.items():
        release = registry.releases(name).get(version)
        if not release or release.integrity != digest:
            return deadline
    holds: list[datetime] = []
    for (name, old, new), untyped in releases.items():
        if untyped and verified_fix(ecosystem, name, old, new):
            continue
        published = (
            registry.releases(name)[new].published
            if ecosystem == "npm"
            else uploads[name, new]
        )
        holds.append(published + COOLDOWN if published else deadline)
    return max(holds, default=None)


def producer_grade(context: Context, bots: list[dict[str, Json]]) -> str:
    """Check the producer's metadata run for this SHA.

    Returns manual when the update changes the producer itself, invalid when no
    run Dependabot started verified this exact head, and verified otherwise.
    The producer's automatic-candidate job must have run, but whether the
    update is automatic is read from the commit by metadata_grade.
    """
    endpoint = f"repos/{context.repo}/contents/{PRODUCER_PATH}"
    trusted = mapping(gh([endpoint, "--method", "GET", "-f", f"ref={context.branch}"]))
    proposed = mapping(gh([endpoint, "--method", "GET", "-f", f"ref={context.head}"]))
    if text(trusted.get("sha")) != text(proposed.get("sha")):
        return "manual"
    runs = entries(
        f"repos/{context.repo}/actions/workflows/dependabot-eligibility.yml/runs?head_sha={context.head}&status=completed&per_page=100",
        "workflow_runs",
    )
    for pr in bots:
        history = entries(
            f"repos/{context.repo}/pulls/{integer(pr.get('number'))}/commits?per_page=100"
        )
        if len(history) != 1 or history[0].get("sha") != context.head:
            return "invalid"
        candidates = [run for run in runs if metadata_run_matches(run, context, pr)]
        if not candidates:
            return "invalid"
        latest = max(candidates, key=lambda run: integer(run.get("id")))
        jobs = entries(
            f"repos/{context.repo}/actions/runs/{integer(latest.get('id'))}/jobs?filter=latest&per_page=100",
            "jobs",
        )
        verified = [job for job in jobs if job.get("name") == PRODUCER_JOB]
        marker = [job for job in jobs if job.get("name") == AUTOMATIC_JOB]
        if (
            latest.get("conclusion") != "success"
            or len(verified) != 1
            or verified[0].get("conclusion") != "success"
            or verified[0].get("status") != "completed"
            or len(marker) != 1
            or marker[0].get("status") != "completed"
            or marker[0].get("conclusion") not in {"success", "skipped"}
        ):
            return "invalid"
    return "verified" if bots else "invalid"


def _team_token(label: str) -> str:
    """Return the separate read-only team token, or raise PolicyError for none."""
    token = (
        TEAM_TOKEN if _transport.get() is not None else os.environ.get(TEAM_TOKEN, "")
    )
    if not token:
        raise PolicyError(f"{label} cannot be read")
    return token


def _team_members(endpoint: str, label: str) -> set[str]:
    """Read one team's member logins with the separate read-only token.

    Raises PolicyError when that token is missing or the team cannot be read,
    so an approval that cannot be checked never counts.
    """
    token = _team_token(label)
    return {text(member.get("login")) for member in entries(endpoint, token=token)}


def approver_team(org: str) -> set[str]:
    """Read the members of APPROVER_TEAM, used where the rules require no team."""
    return _team_members(
        f"orgs/{org}/teams/{APPROVER_TEAM}/members?role=all&per_page=100",
        f"The {APPROVER_TEAM} team",
    )


def required_team(org_id: int, team: int) -> set[str]:
    """Read the members of a team the live rules name by its numeric ID."""
    return _team_members(
        f"organizations/{org_id}/team/{team}/members?role=all&per_page=100",
        f"The required approver team {team}",
    )


def required_team_writes(org_id: int, team: int, repo: str) -> bool:
    """Tell whether a required team holds Write on the repository.

    GitHub counts a required team's approvals only while the team itself can
    write, whatever access its members hold through other grants. Raises
    PolicyError when the team has no access at all (GitHub answers 404) or
    cannot be read, so such an approval never counts.
    """
    label = f"The required approver team {team}"
    repository = mapping(
        gh(
            [
                f"organizations/{org_id}/team/{team}/repos/{repo}",
                "-H",
                "Accept: application/vnd.github.v3.repository+json",
            ],
            token=_team_token(label),
        )
    )
    return mapping(repository.get("permissions")).get("push") is True


def required_teams(repo: str, branch: str) -> dict[int, int]:
    """Return each team the live branch rules require, with its approval count.

    GitHub requires every entry of a pull request rule's required reviewers, so
    each team returned must reach its own count. An entry that requires no
    approval adds nothing. An empty result means the rules require no team.

    Raises PolicyError for a reviewer this policy cannot check the way GitHub
    would: anything but a team, or a team whose file patterns are not exactly
    ["*"]. That is the one list proven to reach every path, and the one the
    owner-approval rule carries. Any other list, a negation above all, can
    leave some path to no team, where APPROVER_TEAM must decide instead. The
    update then stays blocked instead of counting an approval the rules do not
    ask for. So does a rule without a type, or a pull request rule without a
    list of required reviewers: either could hide a required team, and reading
    it as none would let APPROVER_TEAM decide in that team's place. For the
    same reason the response must also require this policy's own head check,
    which every branch it runs on requires: an empty answer could otherwise
    read as naming no team.

    Trust boundary: the answer is GitHub's own evaluation of every active rule
    on the branch, at every level, the one require_live_rule already trusts for
    the head check. Every page is read and a failed request raises. An answer
    that kept one enforced ruleset and dropped another would be GitHub
    misreporting its own enforcement, which this policy cannot detect: GitHub's
    GraphQL reviewDecision ignores rulesets (null on a pull request an active
    required-reviewer ruleset governs, checked 2027-01-01), so it offers no
    second source.
    """
    required: dict[int, int] = {}
    complete = False
    for rule in entries(f"repos/{repo}/rules/branches/{branch}?per_page=100"):
        kind = text(rule.get("type"))
        if kind == "required_status_checks":
            checks = mapping(rule.get("parameters")).get("required_status_checks")
            if not isinstance(checks, list):
                raise PolicyError("Expected required checks")
            complete = complete or any(
                isinstance(check, dict) and check.get("context") == POLICY_CHECK
                for check in checks
            )
        if kind != "pull_request":
            continue
        reviewers = mapping(rule.get("parameters")).get("required_reviewers")
        if not isinstance(reviewers, list):
            raise PolicyError("Expected a list of required reviewers")
        for value in reviewers:
            entry = mapping(value)
            count = entry.get("minimum_approvals")
            if type(count) is int and count == 0:
                continue
            minimum = integer(count)
            reviewer = mapping(entry.get("reviewer"))
            patterns = entry.get("file_patterns")
            if reviewer.get("type") != "Team" or patterns != ["*"]:
                raise PolicyError(
                    "The live branch rules require a reviewer this policy cannot check"
                )
            team = integer(reviewer.get("id"))
            required[team] = max(required.get(team, 0), minimum)
    if not complete:
        raise PolicyError("The live branch rules read do not require the policy check")
    return required


def head_approved(context: Context) -> bool:
    """Require current-head approvals from the teams the live rules require.

    Each required team must hold Write on the repository and reach its own approval
    count from its members. Where the rules require no team, one approval from a
    member of APPROVER_TEAM is required. The reviewer must also be a current
    repository writer. A change request from any current writer, in a team or not,
    still blocks the update. The rules and teams are read only when an approval at
    this head would otherwise count.
    """
    latest: dict[str, dict[str, Json]] = {}
    for pr in context.related:
        number = integer(pr.get("number"))
        for review in entries(
            f"repos/{context.repo}/pulls/{number}/reviews?per_page=100"
        ):
            if review.get("state") not in {
                "APPROVED",
                "CHANGES_REQUESTED",
                "DISMISSED",
            }:
                continue
            user = mapping(review.get("user"))
            if user.get("type") != "User":
                continue
            login = text(user.get("login"))
            permission = mapping(
                gh([f"repos/{context.repo}/collaborators/{login}/permission"])
            )
            if permission.get("permission") not in {"admin", "write", "maintain"}:
                continue
            if login not in latest or integer(review.get("id")) > integer(
                latest[login].get("id")
            ):
                latest[login] = review
    if any(review.get("state") == "CHANGES_REQUESTED" for review in latest.values()):
        return False
    approvers = {
        login
        for login, review in latest.items()
        if review.get("state") == "APPROVED" and review.get("commit_id") == context.head
    }
    if not approvers:
        return False
    required = required_teams(context.repo, context.branch)
    if not required:
        return bool(approvers & approver_team(context.repo.split("/")[0]))
    org_id = integer(
        mapping(mapping(context.run.get("repository")).get("owner")).get("id")
    )
    return all(
        len(approvers & required_team(org_id, team)) >= minimum
        and required_team_writes(org_id, team, context.repo)
        for team, minimum in required.items()
    )


def evaluate_queue(repo: str, run: dict[str, Json], branch: str) -> Decision:
    """Validate a live queue ref; the queue retains the PR and CI requirements."""
    name = text(run.get("head_branch"))
    sha = text(run.get("head_sha"))
    if (
        not name.startswith(f"gh-readonly-queue/{branch}/")
        or not re.fullmatch(r"[0-9a-f]{40}", sha)
        or run.get("conclusion") not in {"success", "skipped"}
        or mapping(run.get("head_repository")).get("full_name") != repo
    ):
        raise PolicyError("Invalid merge-queue candidate")
    reference = mapping(gh([f"repos/{repo}/git/ref/heads/{name}"]))
    if mapping(reference.get("object")).get("sha") != sha:
        raise PolicyError("The queue candidate has moved")
    return Decision(
        0, sha, False, "success", "GitHub generated this current merge-queue candidate"
    )


def evaluate_run(repo: str, run: dict[str, Json], branch: str) -> Decision:
    """Evaluate mutable inputs for a validated run and protected base branch."""
    if run.get("event") == "merge_group":
        return evaluate_queue(repo, run, branch)
    context = load_context(repo, run, branch)
    commit = mapping(gh([f"repos/{repo}/commits/{context.head}"]))
    bots = [pr for pr in context.related if mapping(pr.get("user")).get("login") == BOT]
    intrinsic_bot = (
        mapping(commit.get("author")).get("login") == BOT
        if commit.get("author")
        else False
    )
    number = integer(context.pr.get("number"))
    if not intrinsic_bot and not bots:
        return Decision(
            number,
            context.head,
            False,
            "success",
            "Human-authored commits use normal review",
        )
    verified = (
        mapping(mapping(commit.get("commit")).get("verification")).get("verified")
        is True
    )
    committer = commit.get("committer")
    by_github = (
        isinstance(committer, dict)
        and (committer.get("login"), committer.get("id")) == WEB_FLOW
    )
    if not intrinsic_bot or not verified or not by_github:
        return Decision(
            number,
            context.head,
            False,
            "failure",
            "The dependency commit identity or signature is unverifiable",
        )
    grade = producer_grade(context, bots)
    if grade == "verified":
        grade = metadata_grade(text(mapping(commit.get("commit")).get("message")))
    deadline = _security_hold(repo, commit, bots) if grade != "invalid" else None
    if deadline is not None:
        grade = "manual"
    cooling = deadline is not None and datetime.now(UTC) < deadline
    automatic = grade == "automatic"
    valid = automatic or (grade == "manual" and not cooling and head_approved(context))
    anchor_bot = mapping(context.pr.get("user")).get("login") == BOT
    same_repo = (
        mapping(mapping(context.pr.get("head")).get("repo")).get("full_name") == repo
    )
    if automatic:
        reason = "Verified dependency metadata passed automatic policy"
    elif valid:
        reason = "Valid dependency update approved for this exact head"
    elif cooling and deadline:
        reason = (
            "Security fix unconfirmed. Investigate and review this exact head "
            f"after {deadline.isoformat()}. Rerun the policy if already reviewed."
        )
    elif deadline:
        reason = f"Security fix unconfirmed. {WAITING_REASON}"
    elif grade == "manual":
        reason = WAITING_REASON
    else:
        reason = "Dependency metadata is missing or unverifiable"
    return Decision(
        number,
        context.head,
        valid and anchor_bot and same_repo,
        "success" if valid else WAITING if grade == "manual" else "failure",
        reason,
        grade == "manual"
        and not valid
        and anchor_bot
        and same_repo
        and run.get("event") == "pull_request",
        deadline if cooling else None,
    )


def evaluate(repo: str, run_id: int) -> Decision:
    """Return one required verdict per SHA, with a separate PR auto-merge choice."""
    run = validate_origin(repo, run_id)
    branch = text(mapping(gh([f"repos/{repo}"])).get("default_branch"))
    return evaluate_run(repo, run, branch)


def require_publisher(response: dict[str, Json], app: App) -> None:
    """Authenticate the publisher from GitHub's returned check identity."""
    actual = mapping(response.get("app"))
    if actual.get("id") != app.identifier or actual.get("slug") != app.slug:
        raise PolicyError("The check was not created by the dedicated policy App")
    if actual.get("client_id") is not None and actual.get("client_id") != app.client_id:
        raise PolicyError("The check publisher's client ID differs from configuration")


def start_check(repo: str, head: str, app: App) -> int:
    """Invalidate earlier success before reading mutable policy inputs."""
    if os.environ.get("ACTUAL_POLICY_APP_SLUG") != app.slug:
        raise PolicyError("The publishing credential belongs to another App")
    response = mapping(
        gh(
            [f"repos/{repo}/check-runs", "--method", "POST", "--input", "-"],
            {
                "name": POLICY_CHECK,
                "head_sha": head,
                "status": "in_progress",
                "output": {
                    "title": POLICY_CHECK,
                    "summary": (
                        "Reevaluating the current dependency policy and approvals"
                    ),
                },
            },
        )
    )
    check_id = integer(response.get("id"))
    try:
        require_publisher(response, app)
    except PolicyError:
        if mapping(response.get("app")).get("id") == app.identifier:
            publish(
                repo,
                Decision(
                    0,
                    head,
                    False,
                    "failure",
                    "The check publisher identity could not be verified",
                ),
                app,
                check_id,
            )
        raise
    return check_id


def check_update(decision: Decision) -> dict[str, Json]:
    """Return the check-run update that records a verdict.

    A WAITING verdict keeps the check in progress, retitled so the pull request
    shows what it is waiting for; every other verdict completes the check with
    its conclusion. Nothing completes a waiting run later: the approving review
    starts a new evaluation, and the new run it creates supersedes this one.
    """
    if decision.conclusion == WAITING:
        return {
            "status": "in_progress",
            "output": {
                "title": COOLDOWN_TITLE if decision.cooldown_until else WAITING_TITLE,
                "summary": decision.reason,
            },
        }
    return {
        "status": "completed",
        "conclusion": decision.conclusion,
        "output": {"title": decision.reason, "summary": decision.reason},
    }


def publish(repo: str, decision: Decision, app: App, check_id: int) -> None:
    """Record the verdict on the same authoritative check through the dedicated App."""
    response = mapping(
        gh(
            [
                f"repos/{repo}/check-runs/{check_id}",
                "--method",
                "PATCH",
                "--input",
                "-",
            ],
            check_update(decision),
        )
    )
    require_publisher(response, app)


def publish_verdict(repo: str, run_id: int, app: App) -> Decision:
    """Block a trusted head during evaluation and fail it on any policy error.

    The error names its cause for the job log: a PolicyError's own message, which
    this module writes and which never quotes a response, or else only the
    exception's type. The check itself keeps one fixed title.

    Raises:
        Superseded: The PR closed during the reevaluation, whose check is then
            completed as cancelled, still blocking the head.
        PolicyError: The reevaluation failed, and its check is completed red.
    """
    run = validate_origin(repo, run_id)
    head = run_head(run)
    check_id = start_check(repo, head, app)
    try:
        branch = text(mapping(gh([f"repos/{repo}"])).get("default_branch"))
        require_live_rule(repo, branch, app)
        decision = evaluate_run(repo, run, branch)
    except Superseded:
        publish(repo, Decision(0, head, False, CANCELLED, CLOSED_REASON), app, check_id)
        raise
    except (PolicyError, OSError, KeyError, ValueError, TypeError) as exc:
        publish(
            repo,
            Decision(
                0, head, False, "failure", "Policy reevaluation could not be verified"
            ),
            app,
            check_id,
        )
        cause = str(exc) if isinstance(exc, PolicyError) else type(exc).__name__
        raise PolicyError(
            f"Policy reevaluation failed; the head remains blocked: {cause}"
        ) from exc
    publish(repo, decision, app, check_id)
    return decision


def main(argv: list[str] | None = None) -> int:
    """Validate origin before credential use, or publish through the dedicated App."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate", action="store_true")
    mode.add_argument("--publish", action="store_true")
    args = parser.parse_args(argv)
    try:
        if os.environ.get("GITHUB_EVENT_NAME") != "workflow_run":
            raise PolicyError("Only workflow_run events are accepted")
        with Path(os.environ["GITHUB_EVENT_PATH"]).open() as stream:
            event = mapping(json.load(stream))
        repo = os.environ["GH_REPO"]
        if mapping(event.get("repository")).get("full_name") != repo:
            raise PolicyError("Event repository mismatch")
        run_id = integer(mapping(event.get("workflow_run")).get("id"))
        if args.validate:
            app = configured_app()
            run = validate_origin(repo, run_id)
            branch = text(mapping(gh([f"repos/{repo}"])).get("default_branch"))
            require_live_rule(repo, branch, app)
            if run.get("event") == "merge_group":
                evaluate_queue(repo, run, branch)
            else:
                load_context(repo, run, branch)
            output = f"validated=true\nclient_id={app.client_id}\n"
        else:
            decision = publish_verdict(repo, run_id, configured_app())
            output = (
                f"eligible={str(decision.eligible).lower()}\n"
                f"number={decision.number}\nhead={decision.head}\n"
                f"review={str(decision.review_required).lower()}\n"
            )
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            stream.write(output)
    except Superseded as exc:
        # Writing no output skips every later step: nothing validated, nothing
        # eligible, no review to request.
        print(f"::notice title={POLICY_CHECK}::{exc}")
        return 0
    except (PolicyError, OSError, KeyError, ValueError) as exc:
        print(f"Dependency policy refused the event: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
