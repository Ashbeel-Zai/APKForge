# Contributing to apkforge

Thanks for your interest in improving apkforge. This project is used in real engagements, so correctness and clarity matter more than feature count.

> [!IMPORTANT]
> **For authorized penetration tests and red-team engagements only.** Any contribution must preserve the authorized-use gate (`--authorized`) and the banner in [SECURITY.md](SECURITY.md). We will not accept changes that remove or weaken these safeguards.

## Ground rules

1. **No misuse-enabling changes.** Do not remove `--authorized`, bypass the authorization gate, or add features intended to target systems without consent.
2. **Tests for every fix.** A bug fix without a regression test will be asked to add one.
3. **No second pipeline implementation.** The GUI must keep routing through `cli.main(argv)`. If you add a CLI flag, wire it into the GUI's argv mapping and update `tests/test_cli.py`.
4. **Keep the docs in sync.** If you change a flag, default, or behaviour, update the README and `docs/`.

## Getting set up

```bash
git clone <your-repo-url> apkforge
cd apkforge
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Verify your environment:

```bash
apkforge doctor
QT_QPA_PLATFORM=offscreen python3 -m pytest -q
```

The GUI tests need Qt. Set `QT_QPA_PLATFORM=offscreen` for headless runs (no display needed).

## Running the tests

```bash
# All tests, headless
QT_QPA_PLATFORM=offscreen python3 -m pytest -q

# A single module
QT_QPA_PLATFORM=offscreen python3 -m pytest tests/test_designed_app.py -q

# Integration tests (need APKFORGE_TEST_APK and msfvenom)
pytest -m integration -v
```

Expected baseline: **148 passed, 10 skipped**. If you add tests, update the count in the README and CHANGELOG.

Code style: the codebase is fully annotated and follows PEP 8. Use ASCII quotes in code and config files. Avoid adding new third-party dependencies unless the value clearly outweighs the cost — discuss first.

## How to contribute

1. **Fork** the repository and create a topic branch: `git checkout -b fix/<short-description>`.
2. **Make your change**, with a focused commit and a regression test.
3. **Run the full test suite** headless (above). All tests must pass.
4. **Update documentation** (README, `docs/`, CHANGELOG) if behaviour changed.
5. **Push** your branch and open a pull request.

### Pull request checklist

- [ ] Tests pass: `QT_QPA_PLATFORM=offscreen python3 -m pytest -q`
- [ ] A regression test covers the bug or new behaviour.
- [ ] CLI/GUI argv mapping updated (if a flag changed).
- [ ] README / `docs/` / CHANGELOG updated (if behaviour changed).
- [ ] Authorized-use gate preserved.
- [ ] Commit messages are clear and scoped.

## Reporting bugs

Open an issue with:

- The version (`apkforge --version`).
- Your platform and Python version.
- Exact steps to reproduce and the full traceback (re-run with `APKFORGE_DEBUG=1`).
- Output of `apkforge doctor`.

Please do **not** include real payloads, C2 addresses, or artifacts from a live engagement in public issues.

## Code of conduct

Be respectful and constructive. Assume good faith. Harassment of any kind is not tolerated. Report conduct issues privately to the maintainers.

## License

By contributing, you agree that your contributions are licensed under the project's [MIT License](LICENSE).
