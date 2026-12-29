# Development setup — macOS (Apple Silicon)

Setup for the everyday machine (e.g. a MacBook Air M2) in VS Code. This machine
builds and runs every **Mac** and **Cloud** chat in the build plan; the live
`terraform apply` / AWS steps still run against your own cloud account.

## 1. Toolchain

Install [Homebrew](https://brew.sh) if you don't have it, then:

```bash
brew install git uv            # uv manages Python; Apple-Silicon native
```

Create the environment from the repo root:

```bash
uv venv --python 3.12          # repo requires >= 3.11
source .venv/bin/activate
uv pip install -e ".[dev]"     # installs pytest + ruff
```

## 2. Cloud CLIs (for Cloud chats)

```bash
brew install awscli tfenv
tfenv install latest && tfenv use latest
# optional: brew install azure-cli ; brew install --cask google-cloud-sdk
```

Configure a **named profile** for your lab account — never commit credentials:

```bash
aws configure --profile agent-valet-lab
export AWS_PROFILE=agent-valet-lab AWS_REGION=us-east-1
```

## 3. VS Code

- Open the repo and accept the recommended extensions (`.vscode/extensions.json`).
- Select the interpreter: Command Palette → *Python: Select Interpreter* → `.venv`.
- Ruff format-on-save is already configured in `.vscode/settings.json`.

## 4. Containers (local Kubernetes security and SIEM work)

```bash
brew install colima docker kubectl kind
colima start
```

## 5. Verify

```bash
python scripts/check_env.py --role mac
pytest
ruff check .
```

All three should pass. Optional cloud tools show `WARN` if not installed — that
is fine until you reach a Cloud chat.
