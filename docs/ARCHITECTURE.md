# Architecture

> [!IMPORTANT]
> **For authorized penetration tests and red-team engagements only.** See [SECURITY.md](../SECURITY.md).

This document describes how apkforge is put together: the module map, the two pipelines, and the data flow from CLI arguments to a verified APK.

## Design goals

1. **One pipeline, one source of truth.** The GUI builds an argv list and calls `cli.main(argv)`; there is no second implementation of the injection logic. A test parses the GUI's argv with the real argparse parser to prove they cannot drift.
2. **Fail early, fail typed.** Errors are typed exceptions mapped to documented exit codes, not raw tracebacks. Template/loader correctness is checked by unit tests, not discovered on an engagement.
3. **Verify the artifact, not the working tree.** Post-build checks read the shipped APK on disk, so a class dropped during rebuild cannot pass.

## Module map

### Entry points

| Module | Role |
|---|---|
| `apkforge/__main__.py` | `python3 -m apkforge` → CLI |
| `apkforge/cli.py` | argparse subcommands, pipelines, exit codes |
| `apkforge/designed_app.py` | PyQt6 GUI entry (`python3 -m apkforge.designed_app`) |
| `apkforge/simple_app.py` | Workshop tab, editor, compare, beautify |
| `apkforge/simple_pages.py` | Manifest / Inspector / Signing pages |
| `apkforge/highlight.py` | `QSyntaxHighlighter` for smali/json/xml/java |
| `apkforge/tabs/` | Forge, Doctor, Handler, Smali, Workspace pages |
| `apkforge/workers.py` | worker-thread plumbing + message bus |
| `apkforge/prefs.py`, `backend.py` | settings and backend gate |

### Pipeline core

| Module | Role |
|---|---|
| `config.py` | defaults, paths, keystore config, authorization banner |
| `errors.py` | typed exceptions → exit codes |
| `util.py` | subprocess runner, hashing, workdir, prompts |
| `doctor.py` | dependency probing + versions |
| `toolchain.py` | `javac` / `android.jar` / `d8.jar` discovery |
| `payload.py` | msfvenom wrapper, input validation |
| `apk.py` | apktool/aapt/zipalign wrappers, zip timestamp rewriting |
| `manifest.py` | launchable discovery, permission merge, service/receiver injection |
| `smali.py` | hook injection, payload class copy |
| `sign.py` | keystore generation, apksigner/jarsigner |
| `verify.py` | post-build checks (tree + shipped artifact) |
| `handler.py` | msfconsole `.rc` generation |
| `report.py` | `run.json` schema + human summary |

### Encrypted pipeline

| Module | Role |
|---|---|
| `crypto.py` | AES-256-GCM sealing, key sharding |
| `evasion.py` | anti-sandbox policy, identity randomization, IOC scan |
| `java_templates.py` | the loader's Java source templates |
| `loader.py` | compile → R8 → dex, mapping parsing |
| `stage.py` | asset sealing, native libs, staged delivery |

## Pipeline 1: inline

The original behaviour, unchanged:

1. **Generate payload** — `msfvenom -p android/meterpreter/reverse_tcp LHOST=… LPORT=…` produces a payload APK.
2. **Decode** — `apktool d` on the target and on the payload APK.
3. **Discover launchable activity** — via `aapt dump badging`, handling `activity-alias` and obfuscated names.
4. **Merge permissions** — add INTERNET (and any `--extra-permissions`) to the target manifest.
5. **Inject smali hook** — copy `smali/com/metasploit/**` into the target dex and patch the launchable activity to start the payload.
6. **Rebuild** — `apktool b`.
7. **Align** — `zipalign -p 4` (before signing).
8. **Sign** — `apksigner` (v1+v2+v3), `jarsigner` fallback.
9. **Verify** — signature, alignment, hook, package/activity, etc.
10. **Report** — `run.json` + human summary; optional `msfconsole` handler.

## Pipeline 2: encrypted

Additive; selected by `--stage-mode encrypted` or `--stealth`:

1. **Seal the payload** — extract the payload's `classes.dex`, seal with AES-256-GCM using a random per-build 32-byte key, write to `assets/<random>/<random>.bin`.
2. **Shard the key** — split the key across two int arrays, bound to the host package name, so neither array alone is the key and the shards only decrypt under the correct package.
3. **Generate the loader** — compile Java templates that decrypt the blob in memory, write the plaintext dex to `getCodeCacheDir()`, and open it with `DexClassLoader`.
4. **Obfuscate** — run R8 with `-repackageclasses` to rename every class and method; parse the mapping back so the smali hook and manifest address the entry point by its new name.
5. **Seal literals** — every literal the loader needs (asset path, payload class, stage URLs, detection needles) is stored as ciphertext in a string table, decrypted on first use.
6. **Anti-sandbox / persistence** — compile the chosen policy and, with `--persist`, a boot receiver in a random `android:process`.
7. **Stage delivery** — optional `--stage-url` fetches the blob over HTTPS with cert pinning and jittered backoff, falling back to the embedded asset.
8. **Rebuild, align, sign, verify** — as in the inline pipeline.

### Persistence (`--persist`)

When `--persist` is set, three coordinated changes happen:

1. **Permission** — `android.permission.RECEIVE_BOOT_COMPLETED` is added to the manifest.
2. **Receiver** — a `BroadcastReceiver` is declared with an intent-filter carrying all three triggers: `BOOT_COMPLETED`, `QUICKBOOT_POWERON`, `MY_PACKAGE_REPLACED`. `LOCKED_BOOT_COMPLETED` is deliberately omitted — the loader writes to credential-encrypted storage, which does not exist before the first unlock.
3. **Process** — the receiver and service share the same random `android:process` (e.g. `:x8kq2m1f`), so a crash in the host app's main process does not kill the payload.

The generated receiver's `onReceive(Context, Intent)` simply calls the loader entry point inside a `try/catch(Throwable)` — a boot broadcast must never crash the app. R8 keep rules preserve both the receiver class and its `onReceive` method so renaming cannot remove them. The verifier's **"Boot receiver declared"** check confirms all three triggers survive into the shipped APK.

This feature is covered end-to-end by [`tests/test_persistence.py`](../tests/test_persistence.py), including a real stealth build that decodes the output APK and inspects its manifest.

### R8 mapping shapes

`parse_mapping` handles both shapes R8 emits:

- plain: `void start(android.content.Context) -> a`
- line-numbered (R8 8.x default): `1:1:void start(android.content.Context):0 -> a`

A class R8 inlined away is reported as such instead of returning a placeholder like `R8$$REMOVED$$CLASS$$0`.

## Data flow: GUI → CLI

```text
Widget state ──> ForgePage.collect() ──> validate() ──> to_argv()
                                                        │
                                                        v
                                              cli.main(argv)  ──> artifact
                                                        │
                                                        v
                                              Process Log (stdout bus)
```

Jobs run on a worker thread; a global busy state disables all tab buttons. `tests/test_cli.py` feeds the GUI's argv through the real argparse parser to prove the contract holds.

## Verification model

`verify.py` runs against the **finished artifact**:

- `apksigner verify` — signature
- `zipalign -c -p 4` — alignment
- package name and launchable activity unchanged
- hook present in the launchable activity
- hook target class referenced in the shipped dex (read from the APK on disk)
- sealed asset present and not a plaintext dex
- loader dex packaged, entry class and method signature confirmed by `dexdump`
- service declared `exported=false` in the expected process
- boot receiver declared with all triggers

## Key management

- Keys are random per build, or derived from `--stage-pass`.
- `apkforge stage seal` writes the key to a `<blob>.key` sidecar (mode `0600`) and records it in `run.json` as an audit trail.
- Keystores live under `~/.apkforge/`, with a stable identity per app so re-forging keeps the same signature.

## Known limitations (design-level)

- Play Protect / Play Integrity are server-side; repackaging cannot bypass them.
- `DexClassLoader` dynamic loading is itself a detection signal.
- Signature-verifying targets will refuse to run after repackaging.
- Split APKs (`.apks`, `.aab`) are unsupported; pass the base APK.
- Anti-sandbox is pattern matching, not a guarantee.

