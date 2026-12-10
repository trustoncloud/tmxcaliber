"""Publish integrity checks from trusted default-branch code over candidate data."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import dependabot_policy as policy
from verify_bundle import verify_bundle, verify_candidate

CHECK_NAME = "Policy bundle integrity"
CLOSED_TITLE = "The pull request closed before verification finished"


def current_pull(repo: str, number: int) -> dict[str, policy.Json]:
    """Read an open PR targeting the repository's current default branch.

    Raises:
        Superseded: The PR merged or closed, so it needs no verdict.
        PolicyError: The PR is not open against the current default branch.
    """
    pr = policy.mapping(policy.gh([f"repos/{repo}/pulls/{number}"]))
    branch = policy.text(
        policy.mapping(policy.gh([f"repos/{repo}"])).get("default_branch")
    )
    head = policy.text(policy.mapping(pr.get("head")).get("sha"))
    if pr.get("state") == "closed":
        raise policy.Superseded([number])
    if pr.get("state") != "open" or not policy.matching_pr(repo, pr, head, branch):
        raise policy.PolicyError("The integrity check requires a current open PR")
    return pr


def approved_head(repo: str, number: int, head: str) -> bool:
    """Use GitHub's existing review rules to authorize only the exact current head."""
    current = current_pull(repo, number)
    expected_base = policy.text(policy.mapping(current.get("base")).get("ref"))
    owner, name = repo.split("/", 1)
    response = policy.mapping(
        policy.gh(
            [
                "graphql",
                "-f",
                "query=query($owner:String!,$name:String!,$number:Int!) { "
                "repository(owner:$owner,name:$name) { pullRequest(number:$number) { "
                "headRefOid baseRefName reviewDecision } } }",
                "-f",
                f"owner={owner}",
                "-f",
                f"name={name}",
                "-F",
                f"number={number}",
            ]
        )
    )
    data = policy.mapping(response.get("data"))
    repository = policy.mapping(data.get("repository"))
    pr = policy.mapping(repository.get("pullRequest"))
    if pr.get("headRefOid") != head or pr.get("baseRefName") != expected_base:
        raise policy.PolicyError(
            "The candidate head or base changed during verification"
        )
    return pr.get("reviewDecision") == "APPROVED"


def resolve_candidate(repo: str, event: dict[str, policy.Json]) -> tuple[int, str]:
    """Resolve a trusted PR event or a validated eligibility-producer completion."""
    if policy.mapping(event.get("repository")).get("full_name") != repo:
        raise policy.PolicyError("Integrity event repository mismatch")
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request_target":
        number = policy.integer(policy.mapping(event.get("pull_request")).get("number"))
        pr = current_pull(repo, number)
        return number, policy.text(policy.mapping(pr.get("head")).get("sha"))
    if os.environ["GITHUB_EVENT_NAME"] != "workflow_run":
        raise policy.PolicyError(
            "Only trusted PR and producer-completion events are accepted"
        )
    run_id = policy.integer(policy.mapping(event.get("workflow_run")).get("id"))
    run = policy.validate_origin(repo, run_id)
    branch = policy.text(
        policy.mapping(policy.gh([f"repos/{repo}"])).get("default_branch")
    )
    if run.get("event") == "merge_group":
        decision = policy.evaluate_queue(repo, run, branch)
        return 0, decision.head
    context = policy.load_context(repo, run, branch)
    return policy.integer(context.pr.get("number")), context.head


def update_check(repo: str, identifier: int, state: str, title: str) -> None:
    """Publish a completed result or leave the exact candidate waiting for review."""
    payload: dict[str, policy.Json] = {"output": {"title": title, "summary": title}}
    if state == "waiting":
        payload["status"] = "in_progress"
    else:
        payload.update(status="completed", conclusion=state)
    policy.gh(
        [f"repos/{repo}/check-runs/{identifier}", "--method", "PATCH", "--input", "-"],
        payload,
    )


def main() -> int:
    """Resolve a candidate or verify it with the trusted verifier and review state."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--resolve", action="store_true")
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--fail", action="store_true")
    args = parser.parse_args()
    repo = os.environ["GH_REPO"]
    trusted = Path(__file__).resolve().parents[2]
    if args.resolve:
        with Path(os.environ["GITHUB_EVENT_PATH"]).open() as stream:
            event = policy.mapping(json.load(stream))
        verify_bundle(trusted)
        try:
            number, head = resolve_candidate(repo, event)
        except policy.Superseded as exc:
            # Writing no output skips the candidate checkout and verification.
            print(f"::notice title={CHECK_NAME}::{exc}")
            return 0
        check = policy.mapping(
            policy.gh(
                [
                    f"repos/{repo}/check-runs",
                    "--method",
                    "POST",
                    "--input",
                    "-",
                ],
                {"name": CHECK_NAME, "head_sha": head, "status": "in_progress"},
            )
        )
        identifier = policy.integer(check.get("id"))
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            stream.write(f"head={head}\nnumber={number}\ncheck_id={identifier}\n")
        return 0
    identifier = int(os.environ["INTEGRITY_CHECK_ID"])
    if args.fail:
        update_check(
            repo,
            identifier,
            "failure",
            "Trusted integrity verification could not complete",
        )
        return 0
    try:
        number, head = int(os.environ["PR_NUMBER"]), os.environ["PR_HEAD"]
        if number > 0:
            approved = approved_head(repo, number, head)
        else:
            with Path(os.environ["GITHUB_EVENT_PATH"]).open() as stream:
                event = policy.mapping(json.load(stream))
            queued_number, queued_head = resolve_candidate(repo, event)
            if queued_number != 0 or queued_head != head:
                raise policy.PolicyError("The merge-queue candidate changed")
            approved = True
        valid = verify_candidate(Path("candidate"), trusted, approved)
        update_check(
            repo,
            identifier,
            "success" if valid else "waiting",
            "Generated policy integrity verified"
            if valid
            else "Waiting for approval of this exact policy snapshot",
        )
    except policy.Superseded as exc:
        # Cancelled still blocks a required check, without reporting a problem.
        update_check(repo, identifier, policy.CANCELLED, CLOSED_TITLE)
        print(f"::notice title={CHECK_NAME}::{exc}")
    except (OSError, ValueError, policy.PolicyError) as exc:
        update_check(
            repo,
            identifier,
            "failure",
            f"Policy integrity refused the candidate: {exc}",
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
