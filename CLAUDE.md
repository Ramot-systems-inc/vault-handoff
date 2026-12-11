# vault-handoff

Shared library (npm + PyPI) for the DB-password vault and its E2E hand-off.
[SPEC.md](SPEC.md) is normative: change it first, then both implementations,
then the vectors.

Org-wide rules live in the maintainers' workspace [`CLAUDE.md`](../CLAUDE.md), loaded
automatically when this repo is cloned there.

## Rules

- Changes that add no new feature may be committed and pushed directly to `master`. New features go on a feature branch with a PR.
- Public repo: CI runs on `ubuntu-latest` only, never on self-hosted runners.
- Before pushing, run the same checks CI runs:
  - `cd js && npm run lint && npm test && npm run bundle` (and commit the bundle).
  - `cd python && python -m ruff check . && python -m ruff format --check . && pytest`,
    with the pinned `ruff==0.16.9` (`pip install -e ".[test,lint]"`).
- A protocol change needs a new context version (`vault-handoff/v2`) and new vectors.
  Don't edit `vectors/v1.json` by hand.
- Nothing may write a password: no logs, no files, no storage in the browser
  beyond the memory keeper. The replay tests in both languages check this.
- Keep the deployed formats working: Madash/DAPI HKDF labels, `salt_kdf`/`saltKdf`
  key files, and the legacy pending file.
