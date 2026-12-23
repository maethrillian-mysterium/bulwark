# Pull requests from agents

Agents do not open pull requests under the maintainer's account. GitHub does
not let an author approve their own pull request, so work opened that way could
never be reviewed by the one person who must review it. The `abaddon-agent`
GitHub App opens them instead.

## For an agent

1. Push your branch as usual. Do **not** open a pull request from it.
2. Run the `agent-pr` workflow from `main`:

   ```sh
   gh api -X POST repos/{owner}/{repo}/actions/workflows/agent-pr.yml/dispatches \
     -f ref=main -f 'inputs[head]=<your-branch>' \
     -f 'inputs[title]=fix(verify): ...' -f 'inputs[body]=...'
   ```

   Add `-f 'inputs[draft]=true'` for a draft. The pull request's URL is in the
   run summary.
3. To change it, push to the same branch. There is no need to run the workflow
   again.

Agents never approve or merge, and never turn on auto-merge.

## How it stays safe

- The App key is a secret of the `agent-pr` environment, which only `main` may
  use. The workflow has no push trigger, so a branch cannot run its own version
  of it with the key. It refuses to run if the environment is missing or open
  to other branches.
- The workflow never checks out or runs the agent's branch.
- The App can read code and open pull requests. It cannot push. Its token
  covers this repository only and is revoked when the job ends.

**What it does not do.** It gives agent pull requests their own author. It does
not take away rights an agent already has. Commits still carry the account that
pushed them, and an agent connected through a maintainer's GitHub account can
still technically approve. It could also reach the App key, because anyone who
can merge to `main` or administer the repository can change the workflow that
uses it, and that key works everywhere the App is installed. Closing that needs
the agent to connect through an account without admin or code-owner rights.

## Setup (maintainer, once)

1. Add this repository to the App's installation, with Contents read and Pull
   requests read and write.
2. In **Settings > Environments**, create `agent-pr`. Under **Deployment
   branches and tags** choose **Selected branches and tags** and add the branch
   `main`, nothing else.
3. Merge or close the pull requests agents opened under your account, because
   the next rule blocks them. Then require a pull request with one approval on
   `main`, including code-owner review and **Dismiss stale pull request
   approvals when new commits are pushed**. Leave **Require approval of the
   most recent reviewable push** off while agents push through your account: it
   would not accept your approval. This step comes before the key, so that a
   change to the workflow cannot reach `main` without a review.
4. Generate a private key in the App's settings and add it to that environment
   as the secret `AGENT_PR_PRIVATE_KEY`. Never add it as a repository secret:
   any branch could read it there. Delete the downloaded file.
5. Run the workflow on a small branch. Check that the pull request's author is
   `abaddon-agent[bot]`, that the required checks start, and that you can
   approve it. If not, remove the key and lift the approval rule until it is
   fixed.
