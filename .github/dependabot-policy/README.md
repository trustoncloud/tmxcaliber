# Generated dependency policy

These files are generated together from the reviewed upstream dependency policy.
The manifest records the exact source commit and the SHA-256 digest of each file.
The integrity workflow rejects incomplete or edited snapshots.

Integrity verification executes the default branch's trusted implementation
against a separate checkout of the candidate. An update to the manifest's
expected hashes waits for GitHub's approval of that exact PR head; it cannot
authorize itself by changing the candidate's verifier. The initial bootstrap
requires manual review before the trusted workflow is installed.

Change the upstream policy and let its synchronization workflow open a pull
request here. Do not edit this directory or its generated workflows by hand.
The publisher checks out the snapshot belonging to its trusted workflow commit;
it never executes policy code from the dependency pull request.

The synchronization credential stays in the source repository. Policy evaluation
and merging use separate GitHub App credentials in this repository's protected
automation environment. A generated snapshot does not activate those Apps or
change repository review requirements.
