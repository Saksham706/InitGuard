# `init` Malware Prevention & `InitGuard.exe` Setup Guide

A complete guide for setting up **endpoint protection (`InitGuard.exe`)**, **repository guards**, and **GitHub account/branch protection** to detect, clean, and permanently block the `init` supply-chain/repo infection.

---

## 1. What This Protects Against

The `init` infection typically spreads across Node.js/frontend/backend repositories and developer machines using:
- **Dropper files:** `init`, `init.js`, `init.cjs`, `init.mjs`
- **`package.json` script hijacking:** prepending `node init &&` (or `node init.js &&`) to `dev`, `build`, or other npm scripts
- **Config file injection:** adding a `createRequire(import.meta.url)` shim at the top of `tailwind.config.js`, `postcss.config.js`, `vite.config.js`, or `eslint.config.js`
- **Obfuscated payload tails:** long horizontal whitespace padding (`60+` spaces/tabs) hiding `var bx = '...'`, `new TextDecoder()` + `Uint8Array`, `atob(...)` + `new Function(...)`, or public Ethereum RPC endpoints (`eth.blockscout.com`, `1rpc.io/eth`, `eth.drpc.org`, etc.)

---

## 2. Windows PC Setup (`InitGuard.exe`)

`InitGuard.exe` is a standalone Windows executable (no Node.js or external runtime required) that scans all ready Fixed and Removable drives (`C:\`, `D:\`, USB drives, etc.), cleans infected files, and can run in real time at Windows startup.

### Step 1: Copy `InitGuard.exe` to a permanent folder
Create a dedicated folder on the PC (for example `C:\InitGuard\` or `D:\InitGuard\`) and copy `InitGuard.exe` into it:
```powershell
New-Item -ItemType Directory -Path "C:\InitGuard" -Force
Copy-Item ".\InitGuard.exe" "C:\InitGuard\InitGuard.exe"
```

### Step 2: Run an initial scan & clean
Open **PowerShell** or **Command Prompt**:
```powershell
# Scan all drives (read-only check; exits with code 1 if any threat is found)
C:\InitGuard\InitGuard.exe scan

# Scan and automatically delete dropper files / strip injected payloads
C:\InitGuard\InitGuard.exe clean
```

To scan or clean a specific folder only:
```powershell
C:\InitGuard\InitGuard.exe scan "C:\Users\YourName\Desktop\MyProject"
C:\InitGuard\InitGuard.exe clean "C:\Users\YourName\Desktop\MyProject"
```

### Step 3: Enable real-time protection on Windows startup
Run this once to register `InitGuard.exe watch all` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`:
```powershell
C:\InitGuard\InitGuard.exe install-startup
```
Start the real-time watcher immediately in the current session (or reboot / sign out and back in):
```powershell
Start-Process "C:\InitGuard\InitGuard.exe" -ArgumentList "watch all" -WindowStyle Hidden
```

To remove it from Windows Startup later:
```powershell
C:\InitGuard\InitGuard.exe uninstall-startup
```

### Logs & What Gets Skipped
- **Log file:** `initguard.log` is written automatically in the same folder as `InitGuard.exe`.
- **Skipped directories (`IgnoreDirs`):** Windows system directories (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, `WinSxS`, `WindowsApps`), caches/app internals (`AppData`, `Code Cache`, `GPUCache`, `Service Worker`, `.gemini`, `.codex`, `.npm`, `.cache`, `.vscode`, `Packages`), and dependency/build outputs (`node_modules`, `.git`, `dist`, `build`, `release`, `release-out`). This keeps full-drive scans fast (a few seconds).

### Optional: Rebuilding `InitGuard.exe` from `InitGuard.cs`
Windows includes the C# compiler (`csc.exe`) with .NET Framework 4.x:
```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+ /out:C:\InitGuard\InitGuard.exe .\InitGuard.cs
```

---

## 3. Repository-Level Prevention (3 Layers)

Every Node.js repository should include these three files so `init` cannot run locally, cannot be committed/pushed, and cannot pass CI:

### Layer 1: Scanner Script (`scripts/antivirus-guard.mjs`)
- Scans the repository for `init` / `init.js` / `init.cjs` / `init.mjs`, `node init &&` in `package.json`, `createRequire` shims in config files, and obfuscated payload signatures.
- Wired into `package.json`:
  ```json
  "scripts": {
    "scan": "node scripts/antivirus-guard.mjs",
    "prepare": "node scripts/install-hooks.mjs",
    "predev": "node scripts/antivirus-guard.mjs",
    "dev": "vite",
    "prebuild": "node scripts/antivirus-guard.mjs",
    "build": "vite build"
  }
  ```

### Layer 2: Automatic Git Hooks (`scripts/install-hooks.mjs`)
Runs automatically on `npm install` (via `"prepare"`) or manually via `node scripts/install-hooks.mjs`. It installs:
- `.git/hooks/pre-commit` — blocks committing infected files
- `.git/hooks/pre-push` — blocks pushing infected commits
- `.git/hooks/post-merge` — scans immediately after pulling/merging

### Layer 3: GitHub Actions CI Guard (`.github/workflows/antivirus-guard.yml`)
Runs on every `push` (all branches) and `pull_request` to `main`:
```yaml
name: Antivirus Guard

on:
  push:
    branches: ['**']
  pull_request:
    branches: [main]

jobs:
  antivirus-scan:
    name: Antivirus Guard
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v6

      - name: Setup Node.js 24
        uses: actions/setup-node@v6
        with:
          node-version: 24

      - name: Run Antivirus Guard
        run: node scripts/antivirus-guard.mjs
```

---

## 4. GitHub Account & Branch Protection (Stop Remote Auto-Commits)

If `init` keeps reappearing remotely even after local cleaning, an external token, app, or compromised session is pushing to GitHub. Lock down the GitHub account and repo settings:

1. **Enable Strong 2FA:** Use an Authenticator App or Passkeys (avoid SMS as primary 2FA).
2. **Audit Connected Access:**
   - **Settings -> Applications -> Authorized OAuth Apps & Authorized GitHub Apps:** Revoke any unrecognized or unused apps.
   - **Settings -> Developer settings -> Personal access tokens:** Delete/rotate old tokens.
   - **Settings -> SSH and GPG keys:** Remove any unrecognized keys.
   - **Settings -> Sessions:** Revoke unknown web or mobile sessions.
3. **Clear Cached Windows Git Credentials** after rotating tokens or passwords:
   ```powershell
   cmdkey /delete:git:https://github.com
   ```
   Then re-authenticate cleanly on your next `git fetch` / `git push`.
4. **Enable Branch Rulesets on `main` (Repo -> Settings -> Rules -> Rulesets):**
   - **Target branch:** `main` (or default branch)
   - **Restrict deletions:** Enabled
   - **Block force pushes:** Enabled
   - **Require status checks to pass:** Add `Antivirus Guard`
   - **Require a pull request before merging:** Recommended for shared/collaborative repos

---

## 5. Quick Setup Checklist for a New PC

1. Copy `InitGuard.exe` to `C:\InitGuard\InitGuard.exe`.
2. Run `C:\InitGuard\InitGuard.exe clean` to verify all drives are clean.
3. Run `C:\InitGuard\InitGuard.exe install-startup` and start `watch all`.
4. On every repo, run `npm install` (triggers `prepare` -> `install-hooks.mjs`) and verify `npm run scan` passes.
5. Confirm 2FA and Branch Rulesets (`Antivirus Guard` + block force pushes) are active on GitHub.
