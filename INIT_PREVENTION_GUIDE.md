# `init` Virus Prevention & `InitGuard.exe` Setup Guide

A simple, step-by-step guide to protect your PC and GitHub repositories from the `init` infection.

---

## 1. Install `InitGuard.exe` on Your PC (2 Minutes)

1. **Create a folder and copy `InitGuard.exe` into it:**
   ```powershell
   New-Item -ItemType Directory -Path "C:\InitGuard" -Force
   Copy-Item ".\InitGuard.exe" "C:\InitGuard\InitGuard.exe"
   ```
2. **Scan and clean your whole PC once:**
   ```powershell
   C:\InitGuard\InitGuard.exe clean
   ```
   - `scan` = check all drives without changing anything
   - `clean` = delete `init` / `init.js` / `init.cjs` / `init.mjs` and remove injected code from `package.json` and config files
   - Scan a single folder anytime: `C:\InitGuard\InitGuard.exe scan "C:\path\to\project"`
3. **Turn on automatic background protection at Windows startup:**
   ```powershell
   C:\InitGuard\InitGuard.exe install-startup
   Start-Process "C:\InitGuard\InitGuard.exe" -ArgumentList "watch all" -WindowStyle Hidden
   ```
   *(To turn it off later: `C:\InitGuard\InitGuard.exe uninstall-startup`)*

> **Logs:** Scan results are saved in `initguard.log` next to `InitGuard.exe`. Windows system folders, `AppData`, and `node_modules` are skipped automatically so full scans finish in a few seconds.

---

## 2. Protect Your Project Repositories

Add these 3 files to every Node.js / web repository:

1. **`scripts/antivirus-guard.mjs`** — scans the repo for `init` droppers, `node init &&` in `package.json`, `createRequire` shims, and obfuscated payloads.
2. **`scripts/install-hooks.mjs`** — automatically installs Git hooks (`pre-commit`, `pre-push`, `post-merge`) so infected code cannot be committed or pushed.
3. **`.github/workflows/antivirus-guard.yml`** — runs **Antivirus Guard** on GitHub Actions on every push and pull request.

In `package.json`, keep these scripts:
```json
"scripts": {
  "scan": "node scripts/antivirus-guard.mjs",
  "prepare": "node scripts/install-hooks.mjs",
  "predev": "node scripts/antivirus-guard.mjs",
  "prebuild": "node scripts/antivirus-guard.mjs"
}
```
Run `npm install` once per repo to activate the Git hooks, and `npm run scan` anytime to test.

---

## 3. Set Up GitHub Branch Ruleset (`Protect Main`)

Do this on every GitHub repo so no one (and no compromised token) can force-push or bypass the `Antivirus Guard` check:

1. Open your repository on GitHub -> **Settings** -> **Rules** -> **Rulesets** -> **New ruleset** -> **New branch ruleset**.
2. **Ruleset Name:** `Protect Main`
3. **Enforcement status:** Change from `Disabled` to **`Active`**.
4. **Target branches:** Click **Add target** -> **Include default branch** (or **Include by pattern** -> `main`).
5. **Branch rules — check these boxes:**
   - [x] **Restrict deletions** (blocks deleting `main`)
   - [x] **Block force pushes** (blocks rewriting history on `main`)
   - [x] **Require status checks to pass** -> Click **+ Add checks** -> search and select **`Antivirus Guard`**
   - [x] **Require a pull request before merging** *(recommended if multiple people collaborate on the repo)*
6. Scroll to the bottom and click **Create** (or **Save changes**).

---

## 4. Lock Down Your GitHub Account

If `init` ever appeared on GitHub by itself:
1. **Enable 2FA** (use an Authenticator App or Passkeys in **Settings -> Password and authentication**).
2. **Remove unknown apps/tokens** in **Settings -> Applications** (Authorized OAuth Apps & GitHub Apps), **Developer settings -> Personal access tokens**, **SSH and GPG keys**, and **Sessions**.
3. **Clear saved Windows Git credentials** after rotating tokens:
   ```powershell
   cmdkey /delete:git:https://github.com
   ```
   Then sign in fresh on your next `git push`.

---

## Quick Checklist

- [ ] `C:\InitGuard\InitGuard.exe clean` shows `Total findings: 0`
- [ ] `C:\InitGuard\InitGuard.exe install-startup` enabled
- [ ] Repo has `antivirus-guard.mjs`, `install-hooks.mjs`, and `antivirus-guard.yml`
- [ ] GitHub `Protect Main` ruleset is **Active** with `Antivirus Guard` required
- [ ] GitHub 2FA enabled and old tokens/sessions cleared
