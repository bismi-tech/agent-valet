# Development setup — Windows (NVIDIA RTX)

Setup for the training + labs machine (e.g. an Acer Predator with an RTX 5070
Ti). This machine runs the chats that need a GPU or Windows-only features:
**10** (train a transformer), **11** (evaluation), **18** (payments behavior
model), **28** (local Kubernetes), **33** (Active Directory lab), **39**
(forensics VM).

## 1. GPU drivers + CUDA

- Install the current NVIDIA Game Ready / Studio driver.
- Confirm the GPU is visible:

```powershell
nvidia-smi
```

## 2. Python + PyTorch (CUDA build)

Use Python 3.11+ (3.12 recommended). In a fresh venv install the **CUDA** wheel,
not the default CPU wheel — get the exact command from
<https://pytorch.org/get-started/locally/> for your CUDA version:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
# example CUDA wheel (check the site for the current cuXXX tag):
pip install torch --index-url https://download.pytorch.org/whl/cu124
```

Confirm CUDA is live:

```powershell
python -c "import torch; print(torch.cuda.is_available(), torch.cuda.get_device_name(0))"
```

## 3. WSL2 vs native Windows

- **WSL2 (Ubuntu)** — recommended default for the repo's Python/Terraform tooling
  (parity with macOS). The GPU passes through to WSL2 with a recent driver.
- **Native Windows** — use for the Active Directory work (Windows Server /
  Hyper-V) and the forensics VM, which need Hyper-V.

## 4. Line endings

```powershell
git config core.autocrlf input
```

The committed `.gitattributes` keeps configs and checkpoints from being
CRLF-mangled.

## 5. VS Code

Set the interpreter to `.venv\Scripts\python.exe`. The committed
`.vscode/settings.json` default points at the POSIX path, so on Windows override
it locally via *Python: Select Interpreter*.

## 6. Verify

```powershell
python scripts/check_env.py --role windows
```

`check_env.py` should report `nvidia-smi` and `torch.cuda True` naming the RTX
5070 Ti. (`tests/test_model_shapes.py` arrives with the behaviour transformer.)
