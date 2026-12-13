# Quantum Skynet Bridge

**Official open-source local bridge client for [Quantum Skynet](https://quantum-skynet.org)**: a multi-model AI assistant with document analysis, legal search across 249 countries, and a safe local development workflow.

🌐 **Website:** https://quantum-skynet.org
📥 **Download:** https://quantum-skynet.org/download/skynet_bridge.py
✉️ **Support:** support@quantum-skynet.org

---

## What is Quantum Skynet?

[Quantum Skynet](https://quantum-skynet.org) is an independent AI portal that brings several AI models together in one chat:

- **Multi-model AI assistant**: one chat interface backed by several AI models, with arbiter models that cross-check answers.
- **Document analysis**: upload documents and ask questions, get summaries, translations and structured extracts.
- **Legal search in 249 countries and territories**: find and explain legal information for almost any jurisdiction.
- **Safe local dev workflow**: with this bridge, the chat can work with files and run approved commands on *your* computer, inside a folder you choose.

## What is `skynet_bridge.py`?

`skynet_bridge.py` (Quantum Bridge) is a small, single-file Python client that securely connects the Quantum Skynet chat to your own computer.

- **Outgoing HTTPS only**: the bridge connects to the portal itself. **No inbound ports** are opened on your machine.
- **Standard library only**: Python 3.8+, no third-party packages to install.
- **Your keys stay local**: the bridge key is stored only in `bridge_config.json` next to the script. SSH details (host, user, key path) never leave your computer; the portal only sees a short target alias such as `myserver`.
- **You approve every action**: each terminal command, each overwrite of an existing file and each SSH upload runs only after you click **"✅ Run"** in the chat.

### What the chat can do through the bridge

- Read, create and edit files and folders **strictly inside your workspace folder**
- Run safe terminal commands from an allowlist
- Upload files to **your own** server over SSH (`scp`)

## Built-in safeguards

All checks run **locally, on your computer**, independently of the server:

1. **Folder isolation**: paths are resolved with `os.path.realpath`. Anything outside the workspace (`..`, other drives, system folders such as `C:\Windows`, `C:\Program Files`, `C:\Users`, the registry, devices, camera, microphone) is rejected with `403 Forbidden`.
2. **Command allowlist**: only `python`, `pip`, `node`, `npm`, `git`, `dir`, `ls`, `mkdir`, `type`, `cat`, `echo`, `scp`, `ssh`, `curl`, `pytest`, C/C++ build tools (`gcc`, `g++`, `clang`, `clang++`, `cmake`, `make`), programs built inside the workspace (`./app`), `bash`/`sh` only to run a `.sh` script, and `powershell`/`pwsh` only as `-File script.ps1` (no `-Command`, `-c` or `-EncodedCommand`). Dangerous commands (`format`, `diskpart`, `reg`, `regedit`, `netsh`, `shutdown`, `del /s`, `rm -rf /`, `powershell -enc`) are always refused. Pipes (`|`), `;`, redirections (`>` `<`) and substitutions (`$( )`, backticks) are blocked; chaining is allowed only with `&&`, and each step is checked.
3. **Emergency stop**: `Ctrl+C` or closing the window immediately revokes the bridge key on the portal (same as the **"🛑 Stop bridge"** button in the chat).

Secrets that appear in file contents or command output (API keys, tokens) are masked before being sent back to the chat.

## Signed auto-update (v1.3.0+)

On every start the bridge quietly checks the portal for a newer version. An update is installed only if **all** checks pass:

- the new version is **newer** than the current one (no rollback to older versions);
- the downloaded file matches its **SHA-256** checksum;
- the file carries a valid **Ed25519 signature (RFC 8032)** from the Quantum Skynet owner. The public verification key is embedded in the script as `SIGN_PUBKEY`; the private signing key never leaves the owner.

The update is downloaded to `<script>.tmp`, the previous version is kept as `<script>.bak`, only the script file is replaced atomically, and the bridge restarts with the same arguments. Your workspace, `bridge_config.json`, keys and files are never touched. Signature verification uses only the Python standard library.

To turn auto-update off, start the bridge with `--no-update`.

## Quick start

### Requirements

- Python **3.8 or newer**
- A free account at **https://quantum-skynet.org**

### 1. Download

```bash
curl -O https://quantum-skynet.org/download/skynet_bridge.py
```

Or clone this repository:

```bash
git clone https://github.com/yakovshahiev-art/quantum-skynet-bridge.git
cd quantum-skynet-bridge
```

### 2. Run

```bash
python skynet_bridge.py
```

On first launch the bridge will:

1. Ask you to choose an **isolated workspace folder** (default: `Quantum_Workspace` next to the script).
2. Ask for the **one-time 6-digit code** shown in the **"Connect my computer"** window on [quantum-skynet.org](https://quantum-skynet.org).

That's it. Open the chat on the portal and your computer is connected.

### Command-line options

| Command | Description |
|---|---|
| `python skynet_bridge.py` | Start the bridge (first run asks for a workspace and a pairing code) |
| `python skynet_bridge.py --code` | Connect using a one-time pairing code |
| `python skynet_bridge.py --token <personal-token>` | Connect with a personal token from the **"🖥 My PC bridge"** window on the portal |
| `python skynet_bridge.py --add-ssh` | Add your own server for file uploads (SSH key, no password) |
| `python skynet_bridge.py --no-update` | Start without checking for a signed update |
| `python skynet_bridge.py --reset` | Forget the bridge key (the next run asks for a new code) |

> 🔒 **Never commit `bridge_config.json`.** It contains your personal bridge key. If you keep the bridge in a git repository, add these lines to your `.gitignore`:

```gitignore
bridge_config.json
Quantum_Workspace/
```

## Security & privacy

- The bridge never opens a listening port.
- It never sends your SSH host, username or private key path to the portal.
- All file access is confined to the workspace folder you choose.
- Every potentially risky action needs your explicit confirmation in the chat.
- You can disconnect at any moment with `Ctrl+C`.

Found a security issue? Please email **support@quantum-skynet.org**.

## Links

- 🌐 Quantum Skynet: **https://quantum-skynet.org**
- 📥 Latest bridge: https://quantum-skynet.org/download/skynet_bridge.py
- 💻 Source code: https://github.com/yakovshahiev-art/quantum-skynet-bridge

---

*Quantum Skynet: a multi-model AI assistant for documents, law and development. Try it at [quantum-skynet.org](https://quantum-skynet.org).*
