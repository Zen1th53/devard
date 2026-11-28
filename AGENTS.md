# Repository workflow

- After completing a coherent change and its relevant checks, create a local Git commit before the final response. The user has explicitly requested ongoing commits; do not ask again for routine local commits.
- Keep commits focused when changes can be separated safely. If inheriting a large uncommitted state, preserve it and clearly label a consolidated checkpoint rather than inventing a historical sequence.
- Before staging, inspect the diff and exclude credentials, private keys, local runtime state, generated release archives, dependencies and build outputs. Never discard unrelated user changes to obtain a clean working tree.
- Report the commit hash and actual verification results. State any checks that were skipped or failed; a commit does not certify production readiness.
- Do not push to a remote, rewrite history, or amend an existing commit unless the user requests it.
