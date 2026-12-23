# Pull requests from agents

Agents do not open pull requests under the maintainer's account. GitHub does
not let an author approve their own pull request, so work opened that way could
never be reviewed by the one person who must review it. The `arbiter-review`
GitHub App opens them instead.

## For an agent

1. Push your branch as usual (any name except `main` and `bot/**`). Do **not**
   open a pull request from it.
2. Run the `forge-sign` workflow from `main`:

   ```sh
   gh api -X POST repos/{owner}/{repo}/actions/workflows/forge-sign.yml/dispatches \
     -f ref=main -f 'inputs[source_ref]=<your-branch>' \
     -f 'inputs[title]=fix(verify): ...' -f 'inputs[body]=...'
   ```

   Title and body default to your commit messages. Add
   `-f 'inputs[draft]=true'` for a draft.
3. The App puts your work on `bot/<your-branch>` as a signed commit and opens
   the pull request. Its URL is in the run summary.
4. To change it, push to **your** branch and run the workflow again; it appends
   a commit to the same pull request. Never push to `bot/**`.
5. If `main` moved, merge `main` into your branch and run it again.
6. After a merge, start the next change on a new branch from `main`. A reused
   branch brings the old commit messages into the new pull request, and can
   bring back work that was since reverted on `main`.

Agents never approve or merge, and never turn on auto-merge.

## How it stays safe

- The App key is a secret of the `forge-sign` environment, which only `main`
  may use. The workflow has no push trigger, so a branch cannot run its own
  version of it with the key. It refuses to run if the environment is missing
  or open to other branches.
- The branch being signed is treated as data. Nothing from it is checked out or
  run in the job that holds the key.
- The new commit points at the exact tree the agent pushed, so content and file
  modes are identical. If GitHub does not report the commit as signed, nothing
  is published.
- Before adding to an existing `bot/**` branch, every commit on it must be the
  App's own or a clean "Update branch" merge. A commit anyone else put there,
  such as an accepted review suggestion, stops the run instead of being
  overwritten or vouched for.
- The App's token covers this repository only, has Contents and Pull requests
  write and nothing else, and is revoked when the job ends.

**What it does not do.** It gives agent work its own author. It does not take
away rights an agent already has. An agent connected through a maintainer's
GitHub account can still technically approve. It could also reach the App key,
because anyone who can merge to `main` or administer the repository can change
the workflow that uses it, and that key works everywhere the App is installed.
Closing that needs the agent to connect through an account without admin or
code-owner rights.

## Setup (maintainer, once per repository owner)

1. Install the App on the repository's owner, for this repository only, with
   Contents and Pull requests read and write.
2. In **Settings > Environments**, create `forge-sign`. Under **Deployment
   branches and tags** choose **Selected branches and tags** and add the branch
   `main`, nothing else.
3. Merge or close the pull requests agents opened under your account, because
   the next rule blocks them. Then require a pull request with one approval on
   `main`, including code-owner review and **Dismiss stale pull request
   approvals when new commits are pushed**. Without the last one, work added
   after your approval could be merged unseen. This comes before the key, so
   that a change to the workflow cannot reach `main` without a review.
4. Generate a private key in the App's settings and add it to that environment
   as the secret `FORGE_SIGNER_PRIVATE_KEY`. Never add it as a repository
   secret: any branch could read it there. Delete the downloaded file.
5. Add a branch ruleset for `bot/**` that restricts creations and updates, with
   the App and yourself as the only bypass actors.
6. Run the workflow on a small branch and check that the pull request's author
   is `arbiter-review[bot]` and its commit shows **Verified**. Push a second
   change and run it again, then try a branch that edits a workflow file. If
   the trial fails, remove the key and lift the approval rule until it is fixed.
