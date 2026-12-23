# Bulwark: notes for Claude

- **Do not open pull requests yourself.** Push your branch, then dispatch the
  `forge-sign` workflow so the `arbiter-review` App opens it:
  [docs/agent-prs.md](docs/agent-prs.md). If the workflow fails because its
  environment is not set up yet, open the pull request normally and say so.
- Never approve, merge or enable auto-merge.
- Project conventions and the required checks:
  [.openhands/microagents/repo.md](.openhands/microagents/repo.md).
