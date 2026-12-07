# Generated dependency policy

These files are generated together from the reviewed upstream dependency policy.
The manifest records the exact source commit and the SHA-256 digest of each file.
The integrity workflow rejects incomplete or edited snapshots.

Change the upstream policy and let its synchronization workflow open a pull
request here. Do not edit this directory or its generated workflows by hand.
The publisher checks out the snapshot belonging to its trusted workflow commit;
it never executes policy code from the dependency pull request.

The synchronization credential stays in the source repository. Policy evaluation
and merging use separate GitHub App credentials in this repository's protected
automation environment. A generated snapshot does not activate those Apps or
change repository review requirements.
