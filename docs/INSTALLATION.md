# Installation

Python 3.9 or newer, then:

```bash
git clone <your-repo-url> apkforge
cd apkforge
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

That installs all Python packages: `cryptography` (AES-GCM sealing), `PyQt6` (the GUI), and `pytest` (the test suite). Nothing imports `cryptography` at module load, so the inline pipeline still works without it.

## External tools

`apkforge doctor` is the fastest way to see what you have. It prints each tool's path, version, and an install hint for anything missing.

```bash
apkforge doctor
apkforge doctor --json
```

Both pipelines need: `java`, `apktool`, `aapt`, `zipalign`, `msfvenom`, and `apksigner` (or `jarsigner` as a v1-only fallback).

The encrypted pipeline additionally needs `javac`, an Android `android.jar`, and `d8.jar` from build-tools. apkforge looks for these in `$APKFORGE_ANDROID_JAR` and `$APKFORGE_D8_JAR` first, then `$ANDROID_HOME`, then the usual SDK locations.

## Debian / Ubuntu

```bash
sudo apt install apktool aapt zipalign apksigner openjdk-17-jdk
sudo apt install python3-pyqt6

sdkmanager "build-tools;33.0.2" "platforms;android-33"
export APKFORGE_ANDROID_JAR=$ANDROID_HOME/platforms/android-33/android.jar
export APKFORGE_D8_JAR=$ANDROID_HOME/build-tools/33.0.2/lib/d8.jar
```

msfvenom comes from [Metasploit Framework](https://docs.metasploit.com/docs/using-metasploit/getting-started/nightly-installers.html). If you have `aapt2` but no `aapt`, install the legacy `aapt` package too — apkforge uses `aapt dump badging`.

## macOS

```bash
brew install openjdk@17 apktool
pip install cryptography PyQt6 pytest
```

Install the Android SDK command-line tools and point `APKFORGE_ANDROID_JAR` / `APKFORGE_D8_JAR` at them as above.

## Windows

Install Python from python.org and the official Android SDK tools. PyQt6 installs from PyPI. The GUI tests are validated on Linux; Windows is best-effort.

## Environment variables

| Variable | Purpose |
|---|---|
| `APKFORGE_ANDROID_JAR` | explicit path to `android.jar` |
| `APKFORGE_D8_JAR` | explicit path to `d8.jar` |
| `APKFORGE_KS_PASS` | keystore password, off the command line |
| `APKFORGE_NO_PROMPT` | set by the GUI; prompts become errors |
| `APKFORGE_DEBUG=1` | full traceback on unexpected errors |
| `APKFORGE_TEST_APK` | test APK for integration tests |

## Check it works

```bash
apkforge --version
apkforge doctor
QT_QPA_PLATFORM=offscreen python3 -m pytest -q     # 163 passed, 1 skipped
python3 -m apkforge.designed_app
```

If the GUI opens with a "Backend not available" warning, the Doctor tab will list what's missing. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for the common cases.
