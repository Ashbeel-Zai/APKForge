# GUI Guide

> [!IMPORTANT]
> **For authorized penetration tests and red-team engagements only.** The GUI displays the authorization banner in its Help menu. See [SECURITY.md](../SECURITY.md).

The apkforge GUI is a PyQt6 application over the same CLI pipeline. There is no separate implementation — every action builds a real argument list and calls `cli.main(argv)`.

## Launching

```bash
python3 -m apkforge.designed_app
```

> [!NOTE]
> There is no `--gui` flag. The GUI is launched only as a Python module. If PyQt6 is not installed, install it with `pip install PyQt6` (or your OS package).

On launch, apkforge checks for the required external tools. If any are missing, an in-window warning appears and the **Doctor** tab opens with install hints — so a GUI started from a file manager (no terminal) still tells you what is wrong.

## Layout

The interface uses a black theme: pure-black surfaces with a subtle dark-grey hairline on ordinary cards, tabs, buttons and inputs. Bright white borders mark the active tab, a focused field, and the main panel edge. Syntax highlighting in the Workshop editor is tuned for the dark surface. This is the only GUI; there is no legacy front end.

Three top-level tabs:

| Tab | Purpose |
|---|---|
| **Workshop** | decompile and edit a decoded APK |
| **Forge** | build, handler, manifest, smali, inspector, signing, doctor |
| **Process Log** | monochrome log of everything the CLI prints |

### Menu bar

| Menu | Items |
|---|---|
| **File** | Save settings (Ctrl+S), Quit |
| **View** | Workshop / Forge / Process Log |
| **Help** | About / authorization banner |

## Workshop

The Workshop works on a decoded (apktool) directory.

1. **Decompile APK** — pick an APK with the OS file dialog; apktool decodes it and loads the tree.
2. **Open Decompiled APK folder** — pick an existing decoded directory.
3. **Open in file manager** — reveal the folder in your OS file manager.

The editor shows line numbers and syntax highlighting for `.smali`, `.json`, `.xml`, and `.java`, with a language badge showing the detected type.

Editor actions:

| Action | What it does |
|---|---|
| **Save** / Ctrl+S | write the buffer to disk |
| **Undo** / **Redo** | standard editing |
| **Compare** | unified diff of on-disk vs edited file (uses `difflib.unified_diff`) |
| **Beautify** | reformat XML (pretty print), smali (normalised indentation), or JSON, and save |

> [!NOTE]
> **Compare** shows `--- a/<file> (on disk)` and `+++ b/<file> (edited)` headers, then a unified diff. If the two are identical it reports "Compare: no differences".

**Rebuild & Sign APK** repacks the decoded folder, zipaligns, and signs it via `apkforge rebuild`. Before rebuilding, apkforge syntax-checks the smali tree (broken descriptors, unbalanced `.method` blocks) so a bad edit fails with a clear line number rather than inside apktool.

## Forge › Build

The full chain on one page, split into four sections:

1. **Target APK** — pick the APK and set `--lhost` / `--lport`.
2. **Payload** — choose the payload and quick permission buttons. These permissions are merged into `--extra-permissions` (i.e. what the forged app asks the victim to allow).
3. **Stealth & Delivery** — radio presets *Inside the app (inline)* / *Hidden (stealth)*, with expert fields (loader, anti-analysis, staged delivery) in a collapsible **Advanced stealth options** area.
4. **Signing & Output** — radio presets *Automatic managed keystore* / *My own keystore*, with a collapsible **Advanced output options** area.

Required vs optional fields are clearly labelled. A fixed footer holds **Dry run** and **Build** with a progress bar. After a successful build, **Open result in Workshop** decodes the built APK for editing.

> [!NOTE]
> The **Stealth preset** forces the encrypted pipeline, same as `--stealth`.

## Other Forge tabs

| Tab | What it does |
|---|---|
| **Handler** | writes the matching `handler.rc` and copies the `msfconsole -r` command |
| **Manifest** | permission editing of a decoded folder: filter, count, dangerous-permission warning, quick buttons + custom names with instant manifest writes |
| **Smali** | search every `*.smali`; result count/cap indicator, copy-selected-line, double-click to open in Workshop, one-click beautify-all |
| **Inspector** | runs post-build checks as a table with a pass/fail summary, a failures-only filter, and an export action |
| **Signing** | signs an existing APK via `apkforge sign` |
| **Doctor** | every external tool, its path and version, and an install hint for anything missing |

## Behaviour worth knowing

- The GUI is **non-interactive**: it sets `APKFORGE_NO_PROMPT=1`, so a missing keystore password becomes an error in the Process Log rather than a prompt nobody can answer. Supply passwords via the environment (`APKFORGE_KS_PASS`) or the relevant field.
- Work runs on a **worker thread**; only the main thread touches widgets. The window stays responsive and output streams into the Process Log.
- A **global busy state** disables all tab action buttons while a job runs, preventing overlapping jobs.
- Settings (everything except passwords and keys) save to `~/.apkforge/gui-prefs.json` via **File → Save settings** (Ctrl+S).

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| Ctrl+S | Save current editor buffer / Save settings |
| Ctrl+Z / Ctrl+Y | Undo / Redo in the editor |

## Troubleshooting the GUI

- **GUI will not start / `ModuleNotFoundError: PyQt6`** — install PyQt6 (`pip install PyQt6`).
- **"Backend not available" warning** — open the Doctor tab and install the missing tools.
- **Headless test errors** — set `QT_QPA_PLATFORM=offscreen`.
- **"unexpected keyword argument 'fromline'" on Compare** — fixed in v0.4.2; update to the current build. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

