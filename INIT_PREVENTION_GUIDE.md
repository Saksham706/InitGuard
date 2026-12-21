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

## 2. Protect Your Project Repositories (Copy-Paste These 3 Files)

Add these 3 files to every Node.js / web repository, then run `npm install` once to activate the Git hooks and `npm run scan` to test.

### File 1: `scripts/antivirus-guard.mjs`
Scans the repo for `init` droppers, `node init &&` in `package.json`, `createRequire` shims, and obfuscated payloads.

```javascript
import fs from 'fs';
import path from 'path';

const ROOT = process.cwd();
const IGNORE_DIRS = new Set(['node_modules', 'dist', 'build', '.git']);
const SCAN_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.json', '.html']);
const CONFIG_FILES = new Set([
  'tailwind.config.js',
  'tailwind.config.cjs',
  'tailwind.config.mjs',
  'postcss.config.js',
  'postcss.config.cjs',
  'vite.config.js',
  'vite.config.ts',
  'eslint.config.js',
]);
const BANNED_FILES = new Set(['init', 'init.js', 'init.cjs', 'init.mjs']);
const SELF_REL = path.normalize('scripts/antivirus-guard.mjs');

const IOC_PATTERNS = [
  { name: 'Known dropper variable (bx)', regex: /\bvar\s+bx\s*=\s*['"]-[0-9-]+['"]/ },
  { name: 'EtherHiding / C2 RPC endpoint', regex: /eth\.blockscout\.com|1rpc\.io\/eth|eth\.drpc\.org|ethereum-rpc\.publicnode\.com|ethereum\.publicnode\.com|eth-mainnet\.public\.blastapi\.io|api\.ethplorer\.io/i },
  { name: 'Whitespace-padded hidden payload', regex: /[ \t]{60,}\S/ },
  { name: 'Obfuscated single-line decoder', regex: /new\s+TextDecoder\s*\(\).*Uint8Array/ },
  { name: 'Inline dynamic Function dropper', regex: /\batob\s*\(.*new\s+Function\s*\(/ },
];

const findings = [];

function addFinding(file, line, reason) {
  findings.push({ file, line, reason });
}

function checkPackageJson(fullPath, relPath) {
  try {
    const pkg = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
    const scripts = pkg.scripts || {};
    for (const [key, val] of Object.entries(scripts)) {
      if (typeof val === 'string' && /\bnode\s+init(\.(js|cjs|mjs))?\b/.test(val)) {
        addFinding(relPath, 1, `Script "${key}" executes "node init"`);
      }
    }
  } catch (err) {
    addFinding(relPath, 1, `Failed to parse package.json: ${err.message}`);
  }
}

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        walk(path.join(dir, entry.name));
      }
      continue;
    }

    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full);
    if (path.normalize(rel) === SELF_REL) continue;

    if (BANNED_FILES.has(entry.name)) {
      addFinding(rel, 1, `Banned dropper file "${entry.name}" exists`);
      continue;
    }

    if (entry.name === 'package.json') {
      checkPackageJson(full, rel);
    }

    const ext = path.extname(entry.name).toLowerCase();
    if (!SCAN_EXTS.has(ext)) continue;

    const content = fs.readFileSync(full, 'utf8');
    const lines = content.split(/\r?\n/);

    if (CONFIG_FILES.has(entry.name) && /createRequire\s*\(/.test(content)) {
      addFinding(rel, 1, 'Suspicious createRequire(...) injected into config file');
    }

    lines.forEach((lineText, idx) => {
      const lineNum = idx + 1;
      for (const { name, regex } of IOC_PATTERNS) {
        if (regex.test(lineText)) {
          addFinding(rel, lineNum, name);
        }
      }
      if (lineText.length > 2000 && ext !== '.json') {
        addFinding(rel, lineNum, `Abnormally long single line (${lineText.length} chars) — possible obfuscated payload`);
      }
    });
  }
}

walk(ROOT);

if (findings.length > 0) {
  console.error('\n[ANTIVIRUS GUARD] BLOCKED: Malicious or suspicious payload detected!\n');
  for (const f of findings) {
    console.error(`  - ${f.file}:${f.line} -> ${f.reason}`);
  }
  console.error('\nRemove the malicious code/file before running, committing, or pushing.\n');
  process.exit(1);
}

console.log('[ANTIVIRUS GUARD] Clean: no injected payloads or suspicious scripts found.');
```

### File 2: `scripts/install-hooks.mjs`
Automatically installs `.git/hooks/pre-commit`, `pre-push`, and `post-merge` so infected code cannot be committed or pushed.

```javascript
import fs from 'fs';
import path from 'path';

const gitDir = path.join(process.cwd(), '.git');
if (!fs.existsSync(gitDir)) {
  console.log('[install-hooks] No .git directory found; skipping hook installation.');
  process.exit(0);
}

const hooksDir = path.join(gitDir, 'hooks');
fs.mkdirSync(hooksDir, { recursive: true });

const hookScript = `#!/bin/sh
if [ -f scripts/antivirus-guard.mjs ]; then
  node scripts/antivirus-guard.mjs
fi
`;

for (const hookName of ['pre-commit', 'pre-push', 'post-merge']) {
  const hookPath = path.join(hooksDir, hookName);
  fs.writeFileSync(hookPath, hookScript, { encoding: 'utf8', mode: 0o755 });
}

console.log('[install-hooks] Installed pre-commit, pre-push, and post-merge antivirus hooks.');
```

### File 3: `.github/workflows/antivirus-guard.yml`
Runs **Antivirus Guard** on GitHub Actions on every push and pull request.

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

### Wire into `package.json`
Add these scripts in your project's `package.json`:
```json
"scripts": {
  "scan": "node scripts/antivirus-guard.mjs",
  "prepare": "node scripts/install-hooks.mjs",
  "predev": "node scripts/antivirus-guard.mjs",
  "prebuild": "node scripts/antivirus-guard.mjs"
}
```
*(Note: If your project uses CommonJS instead of `"type": "module"`, either rename the two scripts to `.mjs` as shown above — `.mjs` always works in Node 20/24 regardless of `package.json`.)*

---

## 3. Set Up GitHub Branch Ruleset (`Protect Main`)

Do this on every GitHub repo so no one (and no compromised token) can force-push or bypass the `Antivirus Guard` check.

### Option A: Quick Import Using JSON (Recommended)
1. Save one of the JSON blocks below as `protect-main.json`.
2. Open your repository on GitHub -> **Settings** -> **Rules** -> **Rulesets** -> **New ruleset** -> **Import a ruleset**.
3. Upload `protect-main.json` and click **Create**.

#### For Solo Repos (`protect-main-solo.json`)
Blocks branch deletion and force-pushes while letting you push normal commits directly to your default branch (and `Antivirus Guard` runs automatically on every push):
```json
{
  "name": "Protect Main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "~DEFAULT_BRANCH"
      ]
    }
  },
  "rules": [
    {
      "type": "deletion"
    },
    {
      "type": "non_fast_forward"
    }
  ],
  "bypass_actors": []
}
```

#### For Team Repos (`protect-main-team.json`)
Blocks branch deletion and force-pushes, requires a Pull Request (with 1 approval), and requires the **`Antivirus Guard`** CI check to pass before merging:
```json
{
  "name": "Protect Main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "~DEFAULT_BRANCH"
      ]
    }
  },
  "rules": [
    {
      "type": "deletion"
    },
    {
      "type": "non_fast_forward"
    },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          {
            "context": "Antivirus Guard"
          }
        ]
      }
    }
  ],
  "bypass_actors": []
}
```

### Option B: Manual Setup in GitHub UI
1. Open your repository on GitHub -> **Settings** -> **Rules** -> **Rulesets** -> **New ruleset** -> **New branch ruleset**.
2. **Ruleset Name:** `Protect Main`
3. **Enforcement status:** Change from `Disabled` to **`Active`**.
4. **Target branches:** Click **Add target** -> **Include default branch** (or **Include by pattern** -> `main`).
5. **Branch rules — check these boxes:**
   - [x] **Restrict deletions** (blocks deleting `main`)
   - [x] **Block force pushes** (blocks rewriting history on `main`)
   - [x] *(Team repos)* **Require a pull request before merging**
   - [x] *(Team / PR repos)* **Require status checks to pass** -> Click **+ Add checks** -> search and select **`Antivirus Guard`**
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
