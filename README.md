# BagCheck

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB) ![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A) ![License](https://img.shields.io/badge/license-MIT-blue)

<p align="center"><img src="assets/banner.svg" alt="BagCheck animated banner" width="100%"></p>

BagCheck verifies a BagIt directory before it enters a digital-preservation workflow. It checks the bag declaration, payload manifests, safe relative paths, file presence and checksums without extracting or changing the package.

## Features
- Verifies MD5, SHA-1, SHA-256 and SHA-512 manifest entries.
- Checks payload files are inside `data/` and are represented in a payload manifest.
- Verifies optional tag manifests and rejects unsafe relative paths.
- Produces a concise terminal result or machine-readable JSON.

## Quick start
Python 3.10+; no third-party packages.

```bash
python3 main.py /path/to/bag
python3 main.py /path/to/bag --json
python3 main.py --self-test
python3 -m unittest discover -s tests -v
```

## Scope
BagCheck is a read-only preflight tool. It does not repair packages or replace a preservation repository's ingest policy.

## Layout
- `main.py` - validator and CLI.
- `tests/test_main.py` - synthetic regression cases.
- `assets/banner.svg` - lightweight animated README graphic.
- `.github/workflows/tests.yml` - CI test workflow.

## Contributing
Add a small synthetic bag fixture and a regression test for every new rule. Do not commit real archival payloads or private records.

## License
MIT. See [LICENSE](LICENSE).
