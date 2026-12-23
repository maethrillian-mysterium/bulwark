# Pull requests from agents

Agents do not open pull requests under the maintainer's account. GitHub does
not let an author approve their own pull request, so work opened that way could
never be reviewed by the one person who must review it. The organization's
`abaddon-agent` GitHub App opens them instead.

The workflow that does this lives in the organization's private `catalog`
repository and serves several repositories. This repository is public, so it
holds neither the workflow nor the App's key.

## For an agent

1. Push your branch here. Its name must start with `claude/`. Do **not** open a
   pull request from it.
2. Write the description to `body.md`, following the pull request template. It
   becomes public. Then run the workflow:

   ```sh
   jq -n --rawfile body body.md --arg head claude/my-branch --arg title 'fix(verify): ...' \
     '{ref: "main", inputs: {repository: "bulwark", head: $head, title: $title, body: $body, draft: "false"}}' |
     gh api -X POST repos/maethrillian-mysterium/catalog/actions/workflows/agent-pr.yml/dispatches --input -
   ```

3. Find the pull request by its branch and check that its author is
   `abaddon-agent[bot]`.
4. To change it, push to the same branch. Do not run the workflow again.

If you cannot reach `catalog`, push the branch and ask for the pull request to
be opened. Agents never approve or merge, and never turn on auto-merge.

## What this does and does not protect

- The App can read code and open pull requests. It cannot push or merge, and
  the workflow never runs anything from the agent's branch.
- The author is the App, but the commits still carry the account that pushed
  them. So `main` must not use **Require approval of the most recent reviewable
  push** while agents push through the maintainer's account: the maintainer
  could no longer approve.
- It does not separate agents from the maintainer. An agent connected through
  the maintainer's account can still technically approve. Closing that needs an
  account of its own, without admin or code-owner rights.
