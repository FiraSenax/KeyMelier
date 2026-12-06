# Code signing policy

> **Status (October 2026):** from version 1.8.2 the macOS app is signed with
> the maintainer's Apple Developer ID and notarized by Apple. Windows builds
> published before Certum setup are still **unsigned**. The Certum certificate was
> issued on 26 October 2026, and the real Windows signing probe passed that day.
> New signed candidates must pass their own package checks. The SignPath integration has been removed.
> Each release's notes state the actual signing state per platform.

Windows: Certum SimplySign is configured for signing the app, installer and
uninstaller. The existing GitHub installers remain unsigned; only a newly built,
verified release can change that state. The experimental MSIX path uses a
temporary, self-signed test certificate and has no Store approval. See the
[local test guide](packaging/windows-msix/TESTING.md). A future Store MSIX would
be signed by Microsoft during publication; that does not sign the GitHub EXE.

macOS: signed with the maintainer's Apple Developer ID and notarized by Apple.

## What is signed

- Production macOS packages built from this repository by GitHub Actions on
  reviewed version tags are Developer ID signed and notarized.
- When Windows signing is enabled, the app, setup and embedded uninstaller must
  match the configured Certum certificate and pass native signature and timestamp
  verification. Any failure stops release publication.
- Local MSIX test packages are signed by a temporary test key; only the public
  certificate is retained with the packages. These signatures are not production
  publisher verification. The workflow deletes its private key after signing.
- Bundled third-party libraries are not re-signed.
- Every release lists the source commit, the dependency locks, SHA-256
  checksums, an SBOM and third-party licenses.

Signed RC tag pushes (`vX.Y.Z-rc.N`) use the same signing policy and approvals
and keep checked packages as Actions artifacts. A manual Build run on a reviewed
RC tag can additionally enable `signed_rc` and `publish_rc` to publish a GitHub
prerelease after the full rehearsal and both verified signatures pass. It never
changes the latest stable release. See [RELEASING.md](RELEASING.md).

## Build logs

The Build, Signing check, Windows signing tests and MSIX workflows inspect shell
output before passing it to GitHub. A matching password, key, token, credential
field or per-step environment marker stops the process. The step discards its buffered log, fails
the job and prevents dependent publication. Cleanup still runs. Ordinary steps
show their log after inspection. Steps that receive passwords or private keys
report only their exit status. The Certum login step registers one-time codes
privately during authentication.

At command completion the shell checks staged GitHub output, environment, path,
state and summary files. It also scans the names and bytes of diagnostic files
selected by the job's `KEYMELIER_DIAGNOSTICS` path, including smoke test and
container logs, before releasing the log and runner files. A blocked step
suppresses diagnostic uploads in its job. The log, each runner file and the
diagnostic files combined each have a 32 MiB limit. Use synthetic data in the
cross-platform guard tests to investigate a failure. Coverage is limited to
these shell streams and files. Network traffic, binary packages and separately
executed GitHub actions have their own security boundaries.

## Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [Sven Frank (@FiraSenax)](https://github.com/FiraSenax) |
| Approvers | [Sven Frank (@FiraSenax)](https://github.com/FiraSenax) |

Changes from contributors outside this list are reviewed by a committer before
they are merged. Production signing follows the GitHub environment's protection
rules. The maintainer uses multi-factor authentication for GitHub. Temporary
MSIX test signing is automated and cannot publish a Store app.

## Privacy

KeyMelier does not transfer any information about you, your computer or your
security keys to other networked systems. It only downloads public data:

- FIDO Alliance metadata (`mds3.fidoalliance.org`) and the certificate
  revocation lists of its signer (GlobalSign),
- KeyMelier's signed vulnerability database (`raw.githubusercontent.com`),
- the latest release number (`api.github.com`), to show an update notice.

These requests carry no key data; like any web request they reveal your IP
address to the server. Everything KeyMelier stores (history, settings) stays on
your computer. `--stateless` disables all storage. Details: see "Privacy and security"
in the README.

## Reporting a problem

If a signed KeyMelier binary behaves unexpectedly or you suspect a compromised
release, please open an issue or contact the maintainer via GitHub.
