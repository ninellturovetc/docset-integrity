# DocSet Integrity

A small, offline Python tool for checking whether a package of documents has changed between preparation, handoff and review. It reports missing, unexpected and modified files, and identifies byte-identical duplicates.

Useful for archives, research datasets, procurement document packages, reproducible releases and local records. No accounts, network access, third-party packages, or uploaded documents are required.

## Quick start

Requires Python 3.10+ and a filesystem that supports hard links for writing manifests.

From the repository directory, make a snapshot of a folder and then verify the same folder (or a copy) against it:

```sh
python docset_integrity.py snapshot ./documents ./manifest.json
python docset_integrity.py verify ./documents ./manifest.json
```

On Windows use `py -3` if `python` is unavailable.

The manifest is JSON, containing each relative file path, byte count and SHA-256 digest. It must be stored outside the documents directory. The tool will not overwrite an existing manifest or edit source files.

Verification returns a JSON report, suitable for CI or a human review:
- `clean`: all tracked files match and no extra files were found.
- `different`: at least one file is missing, unexpected, or has different bytes.
- `error`: invalid input or incomplete scan; do not treat as verification.

Exit codes: 0 = success, 1 = differences, 2 = error.

The duplicates list is informational: files with identical bytes may be intentional.

## Privacy and limitations

- Processing is local, but manifests contain **filenames, sizes and hashes**; review them before sharing.
- This is not a digital signature, provenance guarantee, malware scanner, or proof of authenticity. A manifest can itself be tampered with; keep the trusted copy separately.
- Empty folders and metadata such as permissions and timestamps are not verified.
- Symlinks and special files are rejected. Filenames must be portable relative paths. Scans are intended for stable folders, not for adversarial or concurrently changing filesystems.
- Initial release: real-world compatibility and adoption are not established. Feedback and reproducible bug reports are welcome.

## Development

```sh
python -m unittest discover -s tests -v
```

Tests use temporary directories and synthetic documents. No customer data belongs in issues, tests or sample manifests.

## Roadmap

- Test on Windows and macOS.
- Add an optional human-readable report.
- Gather feedback from teams exchanging document packages.

## Contributing

Open an issue for reproducible behavior, propose a small focused pull request, and add or update tests. Never include confidential documents or manifests in a report.

## License

MIT; see [LICENSE](LICENSE).
