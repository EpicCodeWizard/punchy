# Contributing to punchy

Bug reports, questions, feature ideas and pull requests are welcome.

## Reporting bugs and asking questions

- Open an issue at https://github.com/EpicCodeWizard/punchy/issues. Issues are public and searchable.
- Include the punchy version (`python -c "import punchy; print(punchy.__version__)"`), your Python version and OS, the output of `punchy doctor`, and the smallest code or commands that show the problem. A log from `punchy.Link(debug=True)` helps a lot.
- Security problems go through private vulnerability reporting instead. See [SECURITY.md](SECURITY.md).

## Pull requests

1. Fork the repository and create a branch from `master`.
2. Set up a development environment:

   ```bash
   python -m venv .venv && . .venv/bin/activate   # .venv\Scripts\activate on Windows
   pip install -e ".[dev,qr]"
   ```

3. Make your change, then run every check. CI runs the same ones on Linux, Windows and macOS with Python 3.10 to 3.13:

   ```bash
   ruff check src tests
   ruff format --check src tests
   mypy
   python -m pytest -q -rs
   ```

4. Open a pull request against `master` that explains what changed and why.

## Requirements for contributions

- **Tests.** New functionality and bug fixes must come with automated tests in `tests/`. A new connection method needs a loopback end-to-end test like the existing ones in `tests/test_methods.py`.
- **Style.** Code is formatted with `ruff format`, must pass `ruff check` with the project's configuration, and must type check under `mypy` with the strict settings in `pyproject.toml`. Warnings from these tools are treated as errors in CI.
- **Commits.** Use [Conventional Commits](https://www.conventionalcommits.org/) messages, for example `fix: retry the PCP request once`.
- **Changelog.** Add a line for user-visible changes to the top section of [CHANGELOG.md](CHANGELOG.md).
- **Cryptography.** Do not add new cryptographic primitives. punchy uses the [cryptography](https://cryptography.io/) library for X25519, Ed25519, HKDF-SHA256, ChaCha20-Poly1305 and AES-256-GCM, and `os.urandom` for keys and nonces.
- **License.** Contributions are accepted under the project's [MIT license](LICENSE).

## Releases

Releases are made by the maintainer from a signed tag. See "Development" in the [README](README.md#development).
