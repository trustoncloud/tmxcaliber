"""Validate dependency updates and publish a head verdict through a dedicated App."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

type Json = str | int | float | bool | list[Json] | dict[str, Json] | None
type Transport = Callable[[list[str], dict[str, Json] | None, bool], Json]
_transport: ContextVar[Transport | None] = ContextVar("policy_transport", default=None)
POLICY_CHECK = "Dependency update policy"
#: Not a GitHub conclusion: the verdict for a valid update that still needs an
#: approval. Its check stays in progress, which blocks a required check exactly
#: as a failure does, so a red check is left to mean a real problem.
WAITING = "waiting"
WAITING_TITLE = "Waiting for approval of this exact head"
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
#: update that is not automatic. It is also the team named by a repository's
#: owner-approval ruleset.
APPROVER_TEAM = "main-approvers"
#: A read-only token for the approver team, minted apart from the publisher
#: token so that a missing Members grant can fail only an approved update.
TEAM_TOKEN = "APPROVER_TEAM_TOKEN"
WAITING_REASON = f"A current-head approval from {APPROVER_TEAM} is required"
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
        decoded: Json = json.loads(result.stdout)
        return decoded
    except json.JSONDecodeError as exc:
        raise PolicyError("GitHub returned invalid JSON") from exc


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

    conclusion is a GitHub check conclusion, or WAITING for a valid manual update
    that lacks a current-head approval. eligible enables auto-merge for a green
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


def derived_type(message: str, entry: dict[str, str], single: bool) -> str:
    """Grade an entry that has no update-type from the versions the message states.

    Security updates and requirement updates omit update-type, and
    dependabot/fetch-metadata then compares the stated versions. This does the
    same, but only for plain numeric versions that go up and agree with the
    metadata; otherwise it returns no type.
    """
    name = entry.get("dependency-name")
    stated = [
        (before, after)
        for named, before, after in re.findall(
            r"^Updates `(\S+)` from (\S+) to (\S+)$", message, re.MULTILINE
        )
        if named == name
    ]
    if single:
        stated += re.findall(r"^Bumps .* from (\S+) to (\S+)\.$", message, re.MULTILINE)
        stated += requirement_versions(message, name)
    if len(stated) != 1:
        return ""
    before, after = stated[0]
    old = NUMERIC_VERSION.fullmatch(before)
    new = NUMERIC_VERSION.fullmatch(after)
    if (
        old is None
        or new is None
        or entry.get("dependency-version") not in {after, new[1]}
    ):
        return ""
    previous = tuple(int(part) for part in old[1].split("."))
    current = tuple(int(part) for part in new[1].split("."))
    if current <= previous:
        return ""
    if current[0] != previous[0]:
        return "version-update:semver-major"
    if len(previous) < 2 or len(current) < 2 or current[1] != previous[1]:
        return "version-update:semver-minor"
    return "version-update:semver-patch"


def metadata_grade(message: str) -> str:
    """Grade a verified Dependabot commit: automatic only for patch and minor.

    Every entry must be a patch or minor update, by its update-type or, when
    that is absent, by its stated versions. Anything else is manual, which a
    current-head approval can still complete, and never automatic.
    """
    found = metadata_entries(message)
    if found is None:
        return "manual"
    for entry in found:
        kind = entry.get("update-type") or derived_type(message, entry, len(found) == 1)
        if kind not in AUTOMATIC_TYPES:
            return "manual"
    return "automatic"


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


def approver_team(org: str) -> set[str]:
    """Read the approver team's members with the separate read-only token.

    Raises PolicyError when that token is missing or the team cannot be read,
    so an approval that cannot be checked never counts.
    """
    token = (
        TEAM_TOKEN if _transport.get() is not None else os.environ.get(TEAM_TOKEN, "")
    )
    if not token:
        raise PolicyError(f"The {APPROVER_TEAM} team cannot be read")
    return {
        text(member.get("login"))
        for member in entries(
            f"orgs/{org}/teams/{APPROVER_TEAM}/members?role=all&per_page=100",
            token=token,
        )
    }


def head_approved(context: Context) -> bool:
    """Require a current-head approval from a member of the approver team.

    The reviewer must also be a current repository writer. A change request
    from any current writer, in the team or not, still blocks the update. The
    team is read only when an approval at this head would otherwise count.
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
    return bool(approvers) and bool(
        approvers & approver_team(context.repo.split("/")[0])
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
    automatic = grade == "automatic"
    valid = automatic or (grade == "manual" and head_approved(context))
    anchor_bot = mapping(context.pr.get("user")).get("login") == BOT
    same_repo = (
        mapping(mapping(context.pr.get("head")).get("repo")).get("full_name") == repo
    )
    return Decision(
        number,
        context.head,
        valid and anchor_bot and same_repo,
        "success" if valid else WAITING if grade == "manual" else "failure",
        "Verified dependency metadata passed automatic policy"
        if automatic
        else "Valid dependency update approved for this exact head"
        if valid
        else WAITING_REASON
        if grade == "manual"
        else "Dependency metadata is missing or unverifiable",
        grade == "manual"
        and not valid
        and anchor_bot
        and same_repo
        and run.get("event") == "pull_request",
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
            "output": {"title": WAITING_TITLE, "summary": decision.reason},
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
