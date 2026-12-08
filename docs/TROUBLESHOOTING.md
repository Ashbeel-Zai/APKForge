# Troubleshooting

> [!IMPORTANT]
> **For authorized penetration tests and red-team engagements only.** See [SECURITY.md](../SECURITY.md).

This page collects common errors and their fixes. Run `apkforge doctor` first — it reports every external tool, its path, version, and install hint. Set `APKFORGE_DEBUG=1` to get a full traceback for unexpected errors.

## GUI

### `TypeError: unified_diff() got an unexpected keyword argument 'fromline'`

**Symptom:** clicking **Compare** in the Workshop editor crashes with this traceback:

```text
File "apkforge/simple_app.py", line 507, in compare
    difflib.unified_diff(
TypeError: unified_diff() got an unexpected keyword argument 'fromline'
```

**Cause:** the code passed `fromline=` / `toline=`, which are not parameters of `difflib.unified_diff()`. The correct keywords are `fromfile=` / `tofile=`.

**Fix:** this is fixed in v0.4.2. Update to the current build. If you maintain a fork, change the `unified_diff(...)` call in `apkforge/simple_app.py`:

```python
diff = list(
    difflib.unified_diff(
        disk.splitlines(),
        edited.splitlines(),
        fromfile=f"a/{self.current_file.name} (on disk)",
        tofile=f"b/{self.current_file.name} (edited)",
        lineterm="",
    )
)
```

A regression test (`test_workshop_compare_uses_valid_unified_diff_kwargs`) actually invokes `compare()` to guard against a return.

### GUI will not start: `ModuleNotFoundError: No module named 'PyQt6'`

Install PyQt6:

```bash
pip install PyQt6
# Debian/Ubuntu alternative:
sudo apt install python3-pyqt6
```

Launch with `python3 -m apkforge.designed_app` (there is no `--gui` flag).

### "Backend not available" warning on launch

One or more external tools are missing. The Doctor tab opens with install hints. Install the missing tools and relaunch. See [INSTALLATION.md](INSTALLATION.md).

### GUI tests fail headless

Set the Qt platform to offscreen:

```bash
QT_QPA_PLATFORM=offscreen python3 -m pytest -q
```

### Compare / Build buttons do nothing

A global busy state disables all tab action buttons while a job runs. Wait for the current job to finish (progress bar in the Forge Build footer) and check the Process Log for errors.

## `doctor` / toolchain

### A tool is reported missing

Install it and re-run `apkforge doctor`. If a tool is installed but not found, set its path explicitly where supported, or add it to `PATH`.

### `android.jar` / `d8.jar` not found (encrypted pipeline)

Set the environment variables explicitly:

```bash
export APKFORGE_ANDROID_JAR=$ANDROID_HOME/platforms/android-33/android.jar
export APKFORGE_D8_JAR=$ANDROID_HOME/build-tools/33.0.2/lib/d8.jar
```

### `aapt` not found but `aapt2` is installed

apkforge uses `aapt dump badging`. Install the legacy `aapt` package (Debian: `aapt`) alongside `aapt2`.

### `msfvenom` from a snap install fails

Snap-confined Metasploit may not see files in arbitrary directories. Use the official installer or ensure the working directory is accessible to the snap.

## Build errors

### `exit 2` — no authorization

Add `--authorized` to the build command. This is required by policy; see [SECURITY.md](../SECURITY.md).

### `exit 3` — missing external tool

Run `apkforge doctor` and install the missing tool.

### `exit 4` — bad input

Common causes:

- Wrong or missing `--lhost` / `--lport`.
- A raw `--stage-key` supplied for a passphrase-sealed blob, or vice versa. Use the matching `--stage-key` or `--stage-pass`.
- `stage open` with no key at all — supply one of `--stage-key` / `--stage-pass`.

### `exit 5` — payload generation failed

Check `msfvenom` directly and confirm the payload name is one of the supported values. Check `--msfvenom-args` for typos.

### `exit 6` — decode/rebuild failed

Usually apktool failing on resources. Try a different apktool version, or use `--dex-dir smali_classesN` for multi-dex apps near the 64k method limit.

### `exit 7` — signing or verification failed

Ensure `apksigner` is present (or accept the v1-only `jarsigner` fallback). Check that the keystore password is correct via `--ks-pass` or `APKFORGE_KS_PASS`.

### Unexpected error (`exit 1`)

Re-run with `APKFORGE_DEBUG=1` for a traceback and open an issue with the version (`apkforge --version`), platform, and the output of `apkforge doctor`. Do not include real payloads or C2 addresses.

## Encrypted pipeline specifics

### R8 mapping parse failure

apkforge handles both the plain and line-numbered R8 mapping shapes. If you use an unusual R8 version that emits another shape, the loader entry point may not resolve. Run with `--no-obfuscate` to isolate the issue (this leaves readable names).

### apktool 2.7 vs 2.10 timestamps

apktool 2.7 stamps zip entries with the current time; apkforge rewrites all timestamps to a fixed epoch (2016-01-01) after `apktool b`, before alignment and signing. Setting mtimes on the decoded tree does nothing.

### Payload strings still show up in the dex

- Confirm you are using the encrypted pipeline (`--stage-mode encrypted` or `--stealth`), not `inline`.
- Run with `--strict-ioc` to fail the build on any surviving payload string.
- Note that `lib/*.so` remains a loud static signature; use `--no-native-libs` only if you deliver the native stage another way.

### Staged APK ships no payload

That is expected when `--stage-url` is set without `--stage-embed`. Host the blob (written via `--stage-out`) at the URL and ensure the pinned certificate matches the server's leaf cert.

## Persistence (`--persist`)

### Boot receiver not firing after reboot

Check the built manifest with `apktool d`:

```bash
apktool d -f forged.apk -o decoded
grep -A6 '<receiver' decoded/AndroidManifest.xml
```

You should see a `<receiver>` with a `BOOT_COMPLETED`, `QUICKBOOT_POWERON` and `MY_PACKAGE_REPLACED` intent-filter. If it is missing, confirm the build used `--persist` (or `--stealth`, which implies it) and that the verifier reported "Boot receiver declared" as `[ok]`.

> **Note:** `LOCKED_BOOT_COMPLETED` is intentionally absent. The loader writes to credential-encrypted storage, which does not exist before the first unlock, so it cannot start there. The payload starts on the first normal boot after unlock.

On Android 8+ a receiver cannot launch a background service directly from `BOOT_COMPLETED` — the loader uses `startForegroundService`-compatible start paths. If your target's OEM ROM blocks boot receivers, whitelist the app to auto-start.

### Verifying persistence in CI

Run the persistence suite with a test APK and SDK jars configured:

```bash
export APKFORGE_TEST_APK=/path/to/test.apk
export APKFORGE_ANDROID_JAR=$ANDROID_HOME/platforms/android-33/android.jar
export APKFORGE_D8_JAR=$ANDROID_HOME/build-tools/33.0.2/lib/d8.jar
QT_QPA_PLATFORM=offscreen python3 -m pytest tests/test_persistence.py -q
```

Without those variables the unit tests still run; only the end-to-end build is skipped.

## Tests

### A loader-compile test fails with a missing stub

The `tests/stub_android/` tree must be present. It ships with the project; if it is missing, restore it. A module-scope `ImportError` now fails loudly if the fixture disappears.

### Test count differs from the README

Expected baseline: **163 passed, 1 skipped**. If you added tests, update the count in the README and CHANGELOG.

