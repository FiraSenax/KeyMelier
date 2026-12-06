# Roadmap

Work planned after 1.8.0; implementation status is noted where applicable.

## 1.8.8 — stabilize the security release (31 October 2026)

The five selected 1.8.7 feedback areas shipped in
[1.8.8 RC1](https://github.com/FiraSenax/KeyMelier/releases/tag/v1.8.8-rc.1):
native consent, navigation/DOM boundaries, GnuPG/import validation, error handling
and default history encryption. [Review and limits](SECURITY_REVIEW.md).

RC2 adds DOM construction for PIV/OpenPGP/OTP, bounded sync work and retry caching,
total HTTP deadlines, native dialog regressions and expiring sensitive clipboard
copies. Keep the v1 sync/export formats and update paths compatible. Complete CI,
package/signing checks and the [security hardware checklist](HARDWARE_TESTS.md#188-security-release-checklist)
before stable; automated probes do not replace real-key validation.

RC4 updates compatible dependencies and fixes privacy cleanup of the retained
plaintext migration source. RC5 tightens sensitive form lifetimes and duplicate
submission handling, and adds the 1.8.7 upgrade probe to packaged self-tests.
Complete the native credential-store/installer and real-key acceptance pass
before stable; keep the remaining scope limited to demonstrated regressions.

**After 1.8.8:** take independently reviewable remaining secret-lifetime and bridge-contract
improvements in maintenance releases. Key identity remains the larger 1.9 feature.
Narrow on-demand PIN-token permissions (I1) are a 1.8.9 follow-up with separate
PIN/fingerprint/authenticator compatibility testing.
**Windows privilege separation is planned for 1.9 or later**, with its own design
and RC cycle; it is not part of 1.8.8/1.8.9 stabilization. No fixed delivery date.

## 1.8.9 — operation-scoped management unlocks

Implementation preparation (6 November 2026): the UI now supplies the selected
management area to the backwards-compatible `unlock` bridge method. Modern
authenticators receive only that permission; a new unlock replaces the previous
token. Legacy no-scope callers and authenticators without permission tokens keep
their existing access paths. The latter only get local scope enforcement.

Before release, complete the [1.8.9 hardware checklist](HARDWARE_TESTS.md#189-management-permission-checklist)
for PIN, built-in fingerprint verification, old firmware, expiry and cancellation.
Keep this separate from the still-open [1.8.8 stable acceptance](https://github.com/FiraSenax/KeyMelier/issues/39).
RC9 publication and earlier RC observations do not close remaining manual gaps.
RC1 was published on 6 November. RC2, published on 14 November, includes the
merged build/quality updates and interrupted source-download recovery. The
local packaged/native probes, mixed 1.8.8/RC2 data roundtrip and owner-confirmed
OTP permission recovery are recorded in HARDWARE_TESTS.md. Management-scope
hardware acceptance is in progress. RC3 was published on 15 November at
`9f22b78a97339e7bc6e1acad0a1a05942100b90d`, adding the verified empty FEITIAN
passkey-store correction and accurate incomplete-read reporting. Its signed
packages and release checks passed. The owner confirmed installed RC3 empty
FEITIAN reads, the YubiKey 5.8.0 read-after-settings sequence, and removal with
an open PIN dialog or during reading followed by reconnect/recovery. Remaining
UV, in-flight authentication and platform coverage is recorded in HARDWARE_TESTS.md.
The signed RC4 (6 December) passed the ML-DSA-44 function test on the PQC
beta. Prolonged polling with two USB keys exposed a macOS resource leak.
The [signed RC5 build](https://github.com/FiraSenax/KeyMelier/actions/runs/47707879884)
at `da0da0c` was held in draft for testing on 6 December. It includes the
macOS fix, bounded background discovery, clearer read results, cancellation
of multi-key reads, separate results for each algorithm and the Linux Qt
security update. Upgrades from 1.8.8 preserved the test profiles across all
four platform packages. The [RC5 checks](HARDWARE_TESTS.md#signed-189-rc5-package-checks)
record the hardware coverage, including the pending two-key run, reader
recovery and ML-DSA signatures in the signed package.
The application/package version remains
1.8.9; the verified RC tag identifies
the candidate. Publishing it does not approve a stable release or complete the
physical-device checklist.

Next: revalidate the 1.9 identity design against the accepted 1.8.8/1.8.9 code,
starting with additive migration/mixed-version sync tests and early physical
checks of silent recognition on two identical keys without serials. Then implement
recognition, connection-bound assignment and repair/conflict handling. Windows
privilege separation retains its independent design and acceptance cycle.

## Security review follow-ups (27 October 2026)

- **Windows privilege separation (1.9+):** design a small, authenticated helper for raw
  HID management so the web UI need not run elevated. The installed python-fido2
  2.2.1 `WindowsClient` wraps WebAuthn registration/assertion; it does not expose
  arbitrary CTAP2 getInfo, PIN management, credential management or vendor
  commands. It is not a drop-in replacement for the scanner. Preserve selection
  of the actual connected key and test standard/elevated users on Windows.
  Include authenticated IPC, restricted helper operations, cancellation/disconnect,
  helper lifecycle, installation/update/signing and failure recovery. Do not remove
  elevation before equivalent device access has passed hardware tests.
  [Yubico API](https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/client/windows/index.html)
- **Secret lifetime:** shorten DOM, request and task references; where native
  libraries support mutable buffers, wipe those owned buffers after use. Audit
  cancellation/error paths and PIN-token expiry. JS/Python immutable copies and
  bridge serialization prevent an end-to-end zeroization guarantee; do not add
  a cosmetic `memset` and describe all secret copies as erased.
- **Bridge contracts:** extend method-specific input and output types/limits
  around CTAP, PIV, OpenPGP and OATH, including malformed device strings and
  oversized/deep payloads. The current app already has an allow-list, argument
  binding, token-ID validation, error redaction, DOM escaping and a restrictive
  CSP. These remain necessary even if a schema library is introduced.
- **Static checking:** introduce strict mypy/pyright checks in reviewed protocol
  adapters with pinned tooling and typed third-party boundaries, then expand
  coverage. Do not claim whole-project strict coverage by suppressing existing
  errors or using broad `Any`/ignore rules. Current CI runs Ruff and tests.

These are scoped follow-ups from the supplied review, not a claim that a full
security audit has been completed. The license reader treats upstream texts as
plain text and tests script-like content, delayed responses and large exports.

## 1.9 – Tell apart keys of the same model without a serial number

**Detailed implementation plan: [plans/1.9-key-identity.md](plans/1.9-key-identity.md)**
(identity model, states, assistant, repair of mixed entries, sync conflicts, tests,
open hardware questions). The overview below is the original sketch.

### Problem

The history identifies a key by `hash(AAGUID | USB serial)` (`keymelier_core/history.py`,
`key_id`); YubiKeys add the serial read via yubikit. FIDO itself exposes no unique serial,
and many keys report no USB serial either. Two such keys of the same model and firmware
batch therefore share **one** history entry: their passkeys, accounts, lost/replacement
state and sync data are mixed. The attestation certificate does not help – by FIDO
Alliance rules it is shared by at least 100,000 devices; enterprise attestation (CTAP 2.1)
would be unique but is only released for vendor-approved relying parties.

### Approach

**1. Silent recognition credential (all FIDO2 keys).**

- The authenticity test already creates a *non-discoverable* credential (`rk: false`,
  `keymelier_core/attestation.py`), with the user's touch. Keep its credential ID in the
  history entry (`recognition: {credential_id, rp_id, created}`) instead of discarding it.
  No extra touch, no passkey slot used.
- Only the key that created a non-discoverable credential can unwrap its ID. On connect,
  for every history entry of the same AAGUID that has a recognition ID, send
  `getAssertion(rp_id, allowList=[id], options={up: false})` – no touch, no PIN on most
  keys. Success = this is that key; `CTAP2_ERR_NO_CREDENTIALS` = not this one.
- The RP ID stays KeyMelier-internal and can never collide with a real website: use a
  reserved name (`keymelier.invalid`) – and the same one as the authenticity test from
  then on.
- The credential ID is not secret (useless without the key) and is synced with the
  history, so the other computers recognise the key as well.

**2. Smart-card serials as a second source (no touch).** Keys with an OpenPGP applet carry
a manufacturer serial in the AID (e.g. Nitrokey 3, many Feitian models); PIV often has a
card serial too. KeyMelier reads these for the OpenPGP/PIV views already; use them for the
identity when the USB serial is missing.

### Design details to settle

- **Stable entry IDs:** do not derive the history `key_id` from the recognition ID (that
  would rename existing entries and break sync merges). New entries get a random,
  permanent ID; recognition maps a connected key to it. Existing IDs stay.
- **Migration:** an existing shared entry keeps its data; the first key recognised after
  the upgrade (by its first authenticity test) is linked to it, a second key of the same
  model then gets its own entry ("<Model> (2)"). Entries already mixed cannot be split
  retroactively – say so in the UI and the changelog.
- **Keys with `alwaysUv`:** they refuse a silent assertion. Recognise them after unlocking
  (PIN token with `getAssertion` permission for the recognition RP ID); until then show
  them as "not yet recognised" instead of guessing.
- **Keys that ignore `up: false`** (some older FIDO 2.0 firmware waits for a touch): short
  timeout, cancel, remember per model that silent recognition does not work, fall back to
  the current behaviour. Must never make a key blink unexpectedly more than once.
- **Factory reset:** the credential is gone, the key no longer matches – it becomes a new
  entry. That is correct (it is empty); mention it in the lost/replace hints.
- **Several candidates:** one silent assertion per candidate entry of that model (a
  handful at most); run once on connect, never in the polling loop.
- **Privacy:** only the credential ID and the fixed RP ID are stored; the diagnostic report
  gets at most "recognition: yes/no/unsupported" per key, never the ID.

### Tests

- Automated: a simulated CTAP2 authenticator (wraps its own credential IDs, answers
  `up: false`, can require UV, can ignore `up: false`, can be reset); two keys of one
  AAGUID get two entries; migration of a shared entry; sync of recognition IDs between
  computers; `alwaysUv` path; timeout path; reset path; upgrade tests with the 1.8.0
  fixtures.
- Hardware (HARDWARE_TESTS.md, new rows): two identical keys **without** USB serial (e.g.
  2 × Token2 or 2 × Feitian) – separate entries, recognised on a second computer via sync;
  per tested model: does `up: false` stay silent (no blinking)?; a key with `alwaysUv`;
  a reset key.

### Out of scope for 1.9

Splitting entries that are already mixed; recognising keys without FIDO2 (U2F-only).

## 2.0 — review and refine the desktop UI

Planning direction (11 November 2026), without a fixed delivery date: review
navigation, information hierarchy and the presentation of key status, contents
and management actions after the 1.9 identity work. Start with a small set of
mockups and common user tasks before deciding the final scope. Keep keyboard
access, accessibility and all eleven languages part of the design.

Preserve existing history/settings, import/export and sync formats, update paths
and supported platforms. A UI revision alone does not justify replacing storage
or public bridge contracts. Keep technical key recognition distinct from labels
assigned by users. No UI redesign is included in 1.8.9 stabilization.
