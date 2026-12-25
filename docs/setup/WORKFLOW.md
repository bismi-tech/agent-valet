# Build workflow — running the chats across two machines

The build plan lives in the **private** repo `agent-valet-dev` under
`context/build-chats/`. You *read* a chat from there and *build* here, in the
**public** `agent-valet` repo. Never copy the `build-chats/` folder into this
public repo.

## Picking a chat

1. Open `context/build-chats/INDEX.md` (private repo). Pick the lowest-numbered
   chat whose dependencies are all marked **done**.
2. Check the chat's **Machine** tag, and run `python scripts/check_env.py` on
   that machine first.

## One chat = one branch = one draft PR

```bash
git switch main && git pull
git switch -c chat-NN-short-name
# ...build the chat's FILES TO CREATE/MODIFY...
pytest && ruff check .
git push -u origin chat-NN-short-name
```

Open a **draft** PR against `main`. Fiham reviews, merges and tags. Do not merge
your own chat branch.

## Cross-machine handoff

When a chat trains on the Windows box and is evaluated/demoed on the Mac, the
artifact that crosses machines is a **committed checkpoint + a handoff note**
(`handoffs/NN.md` in the private repo) — never an uncommitted working tree:

```bash
# Windows: finish training, commit, push the branch
git push
# Mac: pull the same branch and continue
git switch chat-NN-short-name && git pull
```

## Ground rules (every chat)

- No surprise cloud spend: write IaC, run `terraform plan`, then stop. Fiham
  runs `apply`.
- No real secrets or data: placeholders + `.env` (gitignored); test cards and
  synthetic data only.
- Enforcement stays deterministic — no language model decides an *allow*.
- Numbers in docs/papers come from a saved log with a pre-registered prediction.
- Don't break Layers 1–3, the phase broker or the kill switch; run the full
  test suite before finishing.
