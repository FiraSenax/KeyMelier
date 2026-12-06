# Hardware test matrix

Manual tests with real security keys. Automated checks are described in
[TESTING.md](TESTING.md); what they cannot do (real keys, unplugging, PIN
entry) is recorded here. The public page
[firasenax.github.io/KeyMelier/hardware.html](https://firasenax.github.io/KeyMelier/hardware.html)
is generated from this file (`python3 tools/make_hardware_page.py`).

**Rules**

- Every result is one of: **Passed**, **Failed**, **Not supported** (the key
  cannot do it), **Not tested**.
- Only enter results that were actually observed; say where they come from.
- No serial numbers, account names, PINs or other personal data – only
  model, firmware and the observed behaviour.
- Use test or spare keys. Do not reset keys, delete credentials or change a
  PIN for a test unless the test explicitly needs it and the key is a test key.
- Reports from the community arrive through the issue form
  *Tested with a security key* and are copied here.

## Procedure per row

1. **Detection:** plug the key in. Does it appear in the sidebar with model
   and firmware? Authenticity test (touch if asked)?
2. **Read functions:** *Read key* (enter the PIN). Which areas are read –
   passkeys (list, or search on FIDO 2.0 keys), authenticator (OATH),
   OpenPGP, PIV, OTP slots? Applications the key does not have are
   *Not supported* (see *What this key can do* in the overview).
3. **Cancel and reconnect:**
   a) Open the PIN dialog and close it with *Cancel*/Esc – no PIN attempt
      may be used up (check the counter in the PIN tab).
   b) Unplug the key while *Read key* runs – expected: the message that the
      key was removed while reading; known data stays.
   c) Plug it in again and read again – expected: works.
   d) FIDO 2.0 keys: start the passkey search and *Stop* – results found so
      far stay, sites not asked stay unknown.
4. Enter the **result** and anything unusual, with the date.

## 1.8.9 management permission checklist

Status (2026-11-15): **1.8.9 management-scope acceptance is in progress**.
RC3 is published at `9f22b78a97339e7bc6e1acad0a1a05942100b90d`. It includes
both read corrections verified below. Earlier RC2 observations refer to
`c42768c68bc0434ec73a290e2bcda545e3e70605`; they do not automatically accept
the installed RC3. Remaining rows retain their untested status until observed.
Record exact commit/package, OS, model/firmware and date. Use expendable test
credentials and fingerprints; do not reset keys or alter production settings for
these checks. Preserve existing native confirmations and PIN retry limits.

| Check | Required observation | Status |
|---|---|---|
| Modern PIN unlock | Unlock Passkeys, Fingerprints and Key settings separately where supported. Each area works; switching areas requests confirmation again. A refused/failed operation does not consume an additional automatic PIN attempt. | Passed for Passkeys/Key settings and scope switching on macOS 27.2, YubiKey 5.8.0, installed RC2; Fingerprints Not supported on this key. Earlier rejected source-probe PIN requests stopped without automatic retry; other models remain Not tested. |
| Built-in fingerprint | On representative fingerprint keys, passkey unlock succeeds; BIO_ENROLL/AUTHENTICATOR_CFG either work after their own verification or offer the existing PIN route. Refusal for one area does not disable a supported other area. | PIN-assisted fingerprint listing and local BIO/passkey separation Passed on both supplied FEITIAN preview keys. Their management UV-token route is Not supported; modern scoped UV, physical fingerprint matching and waiting-UV cancellation remain Not tested. |
| Read after settings | After unlocking only settings/fingerprints, Read key requests the read unlock and updates supported content. After a passkey unlock, reading needs no new PIN while the token remains valid. | Passed (owner observation), installed RC3 / 9f22b78, macOS 27.2.1, YubiKey 5.8.0: settings unlock, fresh Read key PIN, then immediate Passkeys without another PIN or error. Earlier RC2 ambiguity remains recorded below; other model/UV combinations remain Not tested. |
| Legacy firmware | Check credentialMgmtPreview and keys without pinUvAuthToken. PIN-based management still works through the library's legacy command. Device-level permission restriction is unavailable; local area checks still apply. | Passed: macOS 27.2, YubiKey 5 NFC 5.2.7 and both FEITIAN preview keys, source probes with owner-entered PIN. FEITIAN empty-store reads require the post-RC2 fix at 56147c1; see below for limits. |
| Lifetime and cancellation | After five minutes or device-side expiry, re-unlock explicitly. Cancel a waiting fingerprint request; lock or unplug/reconnect during PIN/UV; no late result restores the unlock or carries over to another key. A fresh deliberate attempt works. | Passed for the recorded RC2 expiry/cancellation/reconnect checks and, by owner report, installed RC3 removal with an unsubmitted PIN dialog and during Read key, followed by successful reconnect/read. The key model was not separately reported for these two RC3 cases. In-flight PIN/UV authentication, waiting-UV cancellation and device-side expiry remain Not tested. |
| Compatibility | Existing unscoped callers retain their original contract. History/settings, sync and import/export remain readable by supported old versions. No new persistent auth state is written. | Not tested |

Synthetic checks in `test_auth_scopes.py` cover permission separation, one PIN
attempt, actual python-fido2 modern/legacy command selection, replacement,
permission refusal and late-result invalidation. Browser checks in
`tests/ui/secret_forms.cjs` cover each area's request, duplicate suppression,
cleared PIN fields, read-after-settings and scoped UI cleanup. These do not
establish firmware compatibility or count as manual results above.

Separate OTP observation (2026-11-14): the installed, Developer ID signed and
notarized **v1.8.9-rc.1** (`a19dcba`) on macOS **27.2** showed an OTP permission
error with a **YubiKey 5 NFC, firmware 5.2.7**. Input Monitoring was visibly
enabled for KeyMelier in System Settings; a complete app quit/relaunch did not
restore access. The read-only Carbon API reported Secure Event Input active.
This establishes a failed OTP read in that system state, not a missing grant
or a proven sole cause. RC2 adds specific guidance for observed Secure Input.
RC2 follow-up: with Secure Input no longer active, the TCC log explicitly reported
that the stored Input Monitoring code requirement did not match KeyMelier. The
running process and installed RC2 both had the current signing identity; the
stored permission retained an older code hash. Only KeyMelier's `ListenEvent`
approval was reset. After the owner added the installed app again and restarted
it, the owner confirmed that both OTP slots were displayed and that the button
opened the correct permission pane: **Passed (owner observation)**. This confirms
recovery after re-granting Input Monitoring, not recovery through reboot alone.
No OTP slot was programmed, swapped or deleted. This does not accept the
management-scope checklist above.

### Additional local RC2 checks (2026-11-14)

On macOS 27.2, the installed, signed/notarized RC2 passed all **63 packaged
self-test checks** in a temporary profile with device scanning/network disabled.
A separate native probe at the same source commit passed bridge/script loading,
blocked file/data navigation, Cancel as the native default button (activated
programmatically), and four clipboard checks on a private pasteboard. This is
not a physical Enter-key test or a timed test of the user's clipboard manager.
Neither probe reads the user's history, changes
the real clipboard or supplies physical-device acceptance.

A separate isolated process used the original `v1.8.8` code (`630609d`) to write
encrypted fictional history/settings. RC2 reopened that profile with unchanged
history contents, labels, lost/replacement state and settings, then wrote an
export and v1 sync file. Original 1.8.8 reopened RC2's encrypted history/settings
and imported/merged its export/sync. It then wrote an update that RC2 reopened
and imported/merged successfully. **All four roundtrip stages passed.** Export
generation times differ normally; the original release's own restart behavior
provides the baseline for saved security verdicts. The credential backend was
simulated throughout; no native keychain or real sync folder was modified.
This verifies mixed-version data compatibility, not installer or native
credential-store denial/recovery acceptance.

### Real-device PIN probes (2026-11-14)

The probe uses the RC2 Python application/authentication code at `c42768c` with
real keys. The owner enters each PIN into a local secure text field. The test
adapter accepts only PIN retry/key-agreement/token commands and read-only
credential-management commands; PIN changes and credential deletion/update are
blocked by the adapter. Reports contain capabilities and boolean results, no
PINs, tokens, serial numbers, credential IDs or account names. This is a source
hardware probe, not acceptance of the packaged app's complete UI flow.

**YubiKey 5 NFC, firmware 5.2.7, macOS 27.2: Passed** for all 13 completed checks.
The actual legacy `getPINToken` command was used with credentialMgmtPreview;
passkey listing worked and the other management permissions were absent locally.
The PIN retry counter stayed at 8. A pre-cancelled request and unsupported
fingerprint/settings requests sent no additional PIN command. After the full
300-second local lifetime, the cached unlock expired and a new read was blocked
before any device command or automatic authentication retry. Device-side expiry,
waiting fingerprint cancellation and physical unplug/reconnect remain untested.

Two setup attempts preceded this successful run: a connection failure with the
normal app polling in parallel, and an argument-name error in the probe's
read-only adapter after a successful unlock. The normal app was closed and the
adapter fixed and checked before a fresh, owner-authorized PIN attempt. Neither
setup attempt is recorded as a KeyMelier application regression or a passed case.

**YubiKey 5.8.0, macOS 27.2: no complete acceptance yet.** Actual passkey
unlock/listing and a subsequent settings-only unlock succeeded in the first
probe run. The latter replaced the local passkey token and prevented a passkey
read before any credential-management command. The following owner-entered
PIN for the read scope was rejected with `PIN_INVALID`; the retry count was 7.
An owner-requested full repeat was rejected at its first unlock (7 → 6).
The owner then left only this key connected and confirmed knowing its FIDO2
PIN. A read-only inventory independently identified the sole device as a
YubiKey reporting 5.8.0 and the expected AAGUID. The next local dialog required
two matching masked entries before enabling submission. Its single PIN request
was also rejected (6 → 5). PIN testing stopped; no automatic authentication
retry occurred. There was no successful read-after-settings or expiry result in
this source-harness sequence. The cause of the rejected entries is unresolved;
these results are not attributed to an application regression or silently marked
Passed.

At the owner's subsequent explicit request, a further probe independently
verified that only the expected 5.8.0 key was connected, with 5 retries left.
This run added a single-token-request guard, verified against a fake device
before use, and omitted additional scope unlocks. The owner entered the PIN
locally in both masked fields. The sole token request returned `PIN_INVALID`
(5 → 4), and the process exited without retrying. No successful read or expiry
check resulted from this run. This source-harness sequence stopped.

Offline follow-up: five synthetic values (including leading zeroes, spaces
and Unicode) survived the native secure-field/probe return path unchanged.
Thirty synthetic checks through the actual auth/client-PIN code decrypted to
the expected UTF-8 PIN hash for protocols 1/2 and passkeys/settings/read scopes.
The modal result, field entry and shared secret were supplied by the probe;
this does not test physical keyboard input or a real key-agreement peer.
All 18 existing auth scope/lifecycle tests also passed. These checks contacted
no real key and do not resolve the observed hardware rejection. The owner
subsequently identified the key as empty and expendable for testing.
The owner initially authorized a FIDO reset, then reported that the PIN worked
and withdrew the reset request before any reset was armed or executed.

**Subsequent installed RC2 UI checks on the same YubiKey 5.8.0:** The owner
entered the working PIN locally in the app. Passkey management unlocked and
displayed one stored passkey with 99 free slots. Switching to Key settings
required a fresh PIN; after owner entry, the settings were displayed. Switching
back to Passkeys again required a fresh PIN, and the owner-unlocked list loaded
successfully. The PIN pane subsequently reported 8 retries; returning to
Passkeys retained the active passkey-scoped session. No setting, PIN or passkey
was changed. These successful packaged-app observations do not establish the
cause of the earlier rejected source-harness entries.

With the active passkey token, Read key ran without a new PIN prompt. After
more than 300 seconds (318 seconds measured from the observed successful list
load), revisiting Passkeys required a fresh explicit unlock. Opening Read key
also required a PIN. Cancelling that unsubmitted dialog left the retry count
unchanged at 8. Previously displayed passkey content was not proactively hidden
at expiry; the check establishes that a new read requires unlocking.

The owner explicitly unlocked Read key again after expiry; the passkey pane
then loaded without another prompt and the retry counter stayed at 8. The owner
physically disconnected the unlocked key: the app showed no connected key and
retained known data. After reconnect, the passkey pane required a fresh unlock;
a fresh owner-entered settings PIN worked. Read key from that settings session
required its own PIN. The owner reported a successful completion message, but
the next passkey-pane load required unlocking again. The counter stayed at 8.
This last read-after-settings completion is inconclusive and is not marked
Passed; no root cause of that hardware observation is established.

A separate synthetic reproduction found that `read_contents` could return an
empty failure list when passkey management was supported but locked, allowing
the UI to announce success without reading passkeys. A post-RC2 source fix now
reports that area as incomplete, preserves known history, continues other
readable areas and still skips unsupported management. This changes reporting,
not authentication or token lifetime. It is not included in the published RC2
and has not yet received packaged real-key acceptance.

**FEITIAN FIDO2 Security Key(0024): no acceptance.** A later read-only probe
reported HID version 2.1.2 but received `INVALID_COMMAND` for CTAP2 getInfo on
two fresh connections. No PIN was submitted to this device. This does not
establish the key's canonical firmware version or a KeyMelier regression;
device/connection-state diagnosis and the scoped PIN tests remain open.

### Biometric-key follow-up (2026-11-15)

PR #64 at `cbb09c3` passed all CI test, security-analysis, platform-build and
Linux compatibility checks. This is source/build validation; it does not accept
the remaining physical-device cases.

A connected device identified itself as **BioPassFIDO2**, VID/PID `096e:085d`,
AAGUID `77010bd7-212a-4fc9-b236-d2ca5e9d4084`. Its HID version was 1.0.1 (not
established as canonical firmware), with FIDO 2.0/2.1_PRE, PIN protocol 1,
credentialMgmtPreview and userVerificationMgmtPreview. It reported `uv: true`
and `clientPin: false`, without permission-scoped PIN/UV token support. An initial
getInfo call failed with a CTAP error; a fresh connection subsequently read it
successfully. The exact initial error code was not captured.

The owner attempted to set a PIN locally in KeyMelier and reported the PIN
policy rejection message. A subsequent read still reported no PIN set. The
owner clarified that the K33 was **not connected**: the attached BioPass must
not be identified as that K33. No reset was requested or performed for this key.
The [BioPass manufacturer manual, page 10](https://www.ftsafe.com/download/files/FIDO/Manual/BioPass%20FIDO2%20Manual.pdf)
describes a Fingerprint Only mode that cannot be changed to PIN and Fingerprint
without resetting. This is a possible explanation for the observed state, not
a confirmed diagnosis or evidence that the entered PIN was too simple. No
further PIN-setting attempt or fingerprint verification was sent by the probe.

**Both FEITIAN keys subsequently connected:** the owner reported that replacing
the K33's USB cable restored its connection. Inventory then independently found
both keys, each reporting `clientPin: true`, `uv: true` and 8 PIN retries:

| Owner/model identification | USB VID:PID | AAGUID | Reported protocols |
|---|---|---|---|
| BioPassFIDO2 (precise casing model not confirmed) | 096e:085d | 77010bd7-212a-4fc9-b236-d2ca5e9d4084 | FIDO 2.0/2.1_PRE, PIN protocol 1 |
| FEITIAN K33 (owner identified) | 096e:0866 | 12ded745-4bed-47d4-abaa-e713f51d6393 | FIDO 2.0/2.1_PRE, PIN protocol 1 |

Both advertise credentialMgmtPreview and userVerificationMgmtPreview, without
pinUvAuthToken or authenticatorConfig. Both report HID version 1.0.1; canonical
firmware is unconfirmed. The later successful PIN state does not confirm the
earlier Fingerprint Only hypothesis or establish why the first PIN setup failed.

With the normal app closed, an isolated source probe at `c1a011a` selected each
key by its unique AAGUID. The owner supplied three separate local PIN entries
for Passkeys, Fingerprints, then Read. Each key passed 12 of 14 checks: actual
legacy PIN unlocks, local permission separation/replacement, listing one
fingerprint, locally blocking credential reads with a BIO-only token and
reporting that read as incomplete, unsupported settings/management-UV without
a new PIN/device request, pre-cancellation, and one token request per deliberate
PIN entry. Both counters remained 8 → 8. Neither probe verifies a fingerprint
physically, changes a key, accesses real history or exercises the installed UI.

Both initial probes failed their two passkey-read checks. Diagnostic capture
on the K33 showed authenticated metadata with 0 existing credentials and 128
remaining slots, followed by an empty RP-enumeration map. The library then
raised KeyError for missing protocol field 5 (TOTAL_RPS). There was no CTAP
authentication error. A separate synthetic test reproduces that exact response
sequence. The post-RC2 fix skips RP enumeration only for an explicit integer-zero
metadata count; missing/malformed/nonzero counts still enumerate normally.

**Corrected source retests at `56147c103a5d32b77914988d60fd89494c6d6ac8`: Passed**
on both devices, seven checks each, with one fresh owner-entered PIN per key.
Actual Read key/FIDO passkey reading succeeded, metadata confirmed 0 credentials
and 128 free slots, and no unnecessary RP enumeration was sent. Local read-scope
separation, unsupported settings/UV, pre-cancellation and one-request behavior
passed; both counters again stayed 8 → 8. The full backend suite passed 570
tests with two platform skips. These are source-level retests, not a new signed
package acceptance. The initial failures are retained above; the installed
RC2 does not contain this correction. Physical UV matching/cancellation,
enrollment/writes, device-side expiry and other desktop platforms remain open.

### Published RC3 and installed-app follow-up (2026-11-15)

[v1.8.9-rc.3](https://github.com/FiraSenax/KeyMelier/releases/tag/v1.8.9-rc.3)
was published from exact merged commit
`9f22b78a97339e7bc6e1acad0a1a05942100b90d` by successful
[Build run 43697498407](https://github.com/FiraSenax/KeyMelier/actions/runs/43697498407).
Backend/browser checks, all four package builds, all eleven Linux compatibility
jobs, and the final release rehearsal/publication passed. macOS app/DMG
notarization and macOS/Windows signing were verified by the workflow.

An independent local follow-up verified the update signature bound to the RC3
tag, matched all 22 checksum entries to the 24 published assets' reported
digests (the two additional assets are the checksum file and its signature),
and checked the exact source commit and dependency lock. Five downloaded macOS
files matched the signed checksum entries. The extracted app's clean build
metadata named the RC3 tag and source commit; codesign, Gatekeeper and stapled
notarization checks passed. Its designated signing requirement matched the
previous installed app. Latest stable remained v1.8.8 at publication.

The owner subsequently reported that RC3 runs. Metadata read from the installed
`/Applications/KeyMelier.app` independently matched the same clean RC3 commit.
The OS now reports macOS **27.2.1** via sw_vers; earlier rows retained the
previously reported 27.2 rather than retroactively assigning a new OS version.
Per-function installed-app acceptance is recorded only after an observation.

**Installed RC3 empty-store acceptance: Passed (owner observation).** On macOS
27.2.1, the owner selected each FEITIAN key in the installed app, ran Read key
with local PIN entry, and opened Passkeys. Both the K33 and the separate
BioPass showed 0 passkeys and 128 free slots without an error. This accepts the
corrected packaged empty-store workflow on these two keys; it does not accept
fingerprint matching, enrollment, cancellation or other unobserved workflows.

**Installed RC3 read-after-settings: Passed (owner observation).** With only
the YubiKey 5.8.0 connected, the owner unlocked Advanced → Key settings locally,
changed nothing, selected Read key, entered the separately requested PIN, then
immediately opened Passkeys within five minutes. The list loaded without any
further PIN prompt or error. This closes the specific read-after-settings
acceptance gap for installed RC3 on this key; it does not establish the cause
of the earlier RC2 observation or accept modern management UV and in-flight
authentication cases.

**Installed RC3 disconnect checks: Passed (owner observation).** The owner
confirmed both described procedures as working: (1) lock the app, open Read key
without submitting a PIN, remove the key, check that the dialog closes and a
fresh unlock is needed after reconnect; (2) start Read key with local PIN entry,
remove the key while Reading is active, check an interruption message and
retained known data, then reconnect and read successfully. No exact message text
or separate key-model assignment was supplied, so this is limited acceptance
of the reported sequences, not additional per-model matrix coverage. Removing
a key during a read does not establish behavior during an in-flight PIN/UV
authentication command or a waiting fingerprint verification.

## 1.8.8 security release checklist

Record the exact RC/commit, OS, key model/firmware, result and date for each check.
All new manual checks below are **Not tested** until observed. Use a temporary
profile and expendable test keys/accounts; preserve history backups. CI navigation,
dialog and clipboard probes use synthetic data and are not hardware sign-off.

| Check | Acceptance | macOS | Windows | Linux |
|---|---|---|---|---|
| Native consent | Reset, deletion, replacement and sync-file removal show the correct operation/target. Enter defaults to Cancel; Escape/window close cancel where offered. Cancellation changes no key/file. One acceptance authorizes only that request. | Not tested | Not tested | Not tested |
| Disconnect/reconnect | Disconnect while confirmation is open, reconnect the same or another key and accept: the old decision cannot authorize a write. Start a fresh request successfully afterward. | Not tested | Not tested | Not tested |
| Encrypted history upgrade | In a temporary profile with legacy plaintext history, verify equivalent encrypted history and unchanged backup. Restart successfully; with credential store locked/unavailable, block persistence/sync without plaintext fallback or file loss. | Not tested | Not tested | Not tested |
| Rendering/navigation | PIV/OpenPGP/OATH/OTP names and certificate values containing quotes/markup display literally. Forms, selection and focus still work. Foreign file/data/web navigation does not replace the app. | Not tested | Not tested | Not tested |
| GnuPG/import | Known/custom supported GnuPG installations work. A relative/current-directory executable is not chosen. Valid UTF-8/BOM imports work; malformed/oversized files do not partially merge. | Not tested | Not tested | Not tested |
| Clipboard | Copied test OATH code/OTP secret disappears after 30 seconds with app open. Copy different text (and the same text) in another app first: it remains. Certificate/public-key copies remain. Check desktop clipboard-manager behavior separately. | Not tested | Not tested | Not tested |
| Migration privacy | With a disposable old plaintext history, migrate, then disable “Remember websites/accounts”. Both history files lose site/account details, including with history disabled; key labels remain. A locked source produces a warning and can be retried. | Not tested | Passed (RC8, 2026-11-06; isolated synthetic profile, owner UI observations and file verification; WINDOWS_QA_RC8.md) | Not tested |
| Sensitive forms (RC5) | During delayed PIN/password/OATH/OTP requests, submitted secret fields are empty and a second submit starts no additional request. After failure, explicitly re-enter and retry. Cancel/key change clears fields. A late generated OTP secret does not appear on another key. | Not tested | Not tested | Not tested |
| Sync compatibility | Old/new app versions exchange v1 files; damaged peers do not block later healthy peers across rounds. Manual sync retries; repaired files merge. No file is deleted or acknowledged after a failed merge. | Not tested | Not tested | Not tested |

**Stable gate:** all automated checks and signing checks pass for the exact
candidate; supported real-key workflows above have no critical regressions, and
remaining unsupported/untested combinations are explicitly recorded. Verify
macOS notarization and Windows app/installer/uninstaller signing for the actual
RC assets. These checks alone do not turn untested hardware rows into Passed.

For 1.8.8 stable, prioritize native consent (Enter/Escape/close, disconnect and
single-use authorization) and conditional clipboard expiry on real Windows and
Linux desktops. Every new release must pass the signed advisory database's
14-day freshness gate. Review new vendor/MDS evidence before re-signing; do not
only advance the timestamp or relax the gate. Review evidence is recorded in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md).

### Final 1.8.7 → 1.8.8 desktop upgrade pass

Use a disposable OS user/profile with synthetic history and spare keys. Record
the exact installed candidate and OS for each observation; do not copy private
production history into a test report.

1. Install 1.8.7, create synthetic history, labels and settings, then close it.
2. Install the candidate over it. Verify labels/settings/sync identity, encrypted
   history and the retained plaintext original; close and reopen the app.
3. Lock or deny access to the **native** credential store. History/sync must be
   blocked visibly without overwriting either file or reverting to plaintext.
   Unlock the store and retry/restart; original entries must return.
4. Disable “Websites/accounts merken” with history enabled and disabled. Check
   both files, restart and re-enable history: removed account details stay gone.
5. Make the retained plaintext source non-writable in this test profile. An
   opt-out must show the cleanup warning; restore access and retry successfully.
6. Run native consent and clipboard checks above on Windows/Linux desktops,
   including identical text copied by another app. Use spare keys for destructive
   operations and record unsupported features separately.

The packaged RC5 upgrade probe automates the data transitions with a synthetic
credential store. It does not mark any manual row above as Passed.

## YubiKey PQC Beta over USB on macOS (2026-12-06)

Tested a YubiKey with firmware `6.0.0.beta.0` on macOS 27.2.1 (arm64).
The KeyMelier source tests used a working tree based on
`358e8706c7ccfec8a64f20afd900d60a3bc28144` with the PQC changes in this
revision. The scanner and smart card reader identified the same device with
a second YubiKey connected. Hardware results apply to the listed operations.

| Test | Result | Observation |
|---|---|---|
| FIDO2 function test over USB HID | Passed | Requested one algorithm at a time with `rk=false`. Registration, sign-in and local verification passed for ML-DSA-44, ML-DSA-65, ML-DSA-87, ES256, EdDSA and ES384. ML-DSA assertion signatures measured 2420, 3309 and 4627 bytes respectively. The key reported 154 free slots before and after. An initial ML-DSA-44 sign-in was denied after waiting for touch. A fresh run with prompts for both touches succeeded. |
| Discoverable ML-DSA passkeys | Passed | The owner entered the FIDO2 PIN locally. For each of the three parameter sets a new test RP was used. Authentication by RP alone returned the expected credential and user, with presence and verification flags and a valid signature. Scoped KeyMelier management renamed and deleted each test credential. Re-reading confirmed the names, then an empty test RP and the original storage counts. PIN retries were 8 before and after. |
| WebAuthn in Chrome 158.0.8127.108 | Passed | A local relying party verified the origin, challenge, selected algorithm and assertion signature for each ML-DSA variant. Chrome reported a non-discoverable credential in each case. The initial test page needed a user display name before Chrome accepted the request. |
| PIV signatures | Passed | Yubico's standalone yubikit 1.0.0b0 generated ML-DSA-44, -65 and -87 on the device in empty retired slot 95. Verified signatures over a message, a message with context and a 64 KiB message using external μ. Verified each CSR and self-signed certificate, then stored and read back the certificate. |
| PIV key encapsulation | Passed | Generated ML-KEM-512, -768 and -1024 in slot 95 with the standalone SDK, using its native API for 512. OpenSSL 4.1.0 encapsulated twice per public key. Each device decapsulation returned the matching 32-byte secret. |
| PIV certificate handling in KeyMelier | Passed | Initially the SDK saw applet version 0.0.1 and the PIV read failed. After resolving the preview version per connection, KeyService recognized each of the six PQC keys with its origin and policy, both alone and with its certificate. Every PEM export matched the original SHA-256 fingerprint. Slot 95 was checked empty before use and after each cleanup. The PIV PIN counter was 3 before and after the signature and encapsulation tests. |
| Attestation signatures | Passed | Verified the packed FIDO attestation with its ES256 leaf key. For all six PIV keys the slot F9 certificate verified the ML-DSA-87 signature over the matching public key. |
| Manufacturer trust chain | Not tested | The 2026 preview issuers were absent from the public preview CA bundle examined during this run. |
| Other interfaces | Passed for discovery | FIDO2 getInfo over USB CCID reported all six algorithms. The KeyMelier source read the interface configuration, OpenPGP information and OATH status. OATH initially reported the placeholder 0.0.1. Follow-up reads with the connection-specific correction resolved version 6.0.0 in OATH, PIV and OpenPGP. All three application information reads succeeded. |
| OTP status on macOS | Passed on second USB port | The first source read returned `otp_permission`. Later the OS reported a CCID power-on error on that port, including after reconnect. With the key at a different port, the ordinary KeyService read returned both slots. Four reads over the actual serial-matched USB smart card interface after an injected HID permission denial returned the identical status. PIV remained readable after these operations. The service probe suppressed automatic attestation. No OTP slots or macOS permissions were modified. |
| Reader discovery with the FIDO device held | Passed | With the local scanner lock deliberately held, the service returned a retryable busy status. After release, the service rediscovered all four applets on the matching key with a second YubiKey connected. This controlled contention test leaves the cause of the first port's communication error open. |
| Mac PR package UI | Passed for applets and selection | The CI app with an ad-hoc signature from [run 47633028400](https://github.com/FiraSenax/KeyMelier/actions/runs/47633028400), merge commit aaaeea0, passed 63 local startup checks. In an isolated stateless profile on the second port with two keys, the beta view recovered from 3 to 7 available areas after the initial attestation wait. PIV slots, OTP slot status, OpenPGP 3.4 and empty OATH accounts rendered. All six signature algorithms appeared and ML-DSA-44 could be selected. While waiting, the view briefly offered ES256 as its only algorithm. This observation prompted the subsequent busy-state UI correction. No signature operation or device write was initiated from the function test form. |
| Corrected Mac PR package | Passed for busy-state recovery | The ad-hoc [build at e61fb22](https://github.com/FiraSenax/KeyMelier/actions/runs/47635043912) passed 66 local startup checks, including the three ML-DSA software verifiers. During automatic attestation the beta's function test showed a busy message and retry button. After the wait ended, all six algorithms became available automatically and ML-DSA-87 could be selected. The user did not start a signature test in this build. |
| NFC, Windows, Linux, physical disconnect during operation | Not tested | The source tests and the Chrome run used USB on macOS. |

## Signed 1.8.9-rc.4 and macOS HID polling (2026-12-06)

The [published RC4](https://github.com/FiraSenax/KeyMelier/releases/tag/v1.8.9-rc.4)
at `c7e4224b22710de65583e29b9ac151ad2e55f4a0` preserved the 24 files
verified in the draft. The signed update manifest, Mac signing team,
notarization and Gatekeeper checks passed. The app in the DMG and ZIP passed
the identity comparison. The extracted app passed 66 packaged startup checks.
The RC3 updater authenticated the public Mac DMG in the candidate channel.
The stable channel remained at 1.8.8.

| Test | Result | Observation |
|---|---|---|
| Signed Mac app, prolonged USB polling | Failed | After about 30 minutes in a separate stateless profile with a PQC Beta and a Nano, both keys appeared disconnected. Both were still enumerated in the USB registry. The app's scanner was waiting in `IOHIDDeviceOpen` and the registry attributed 2,038 `IOHIDLibUserClient` instances to its process. A separate FIDO open failed. Terminating the test process released the clients. A fresh process detected both devices before any physical reconnect. |
| Signed Mac app, reader views after restart | Passed | On the selected beta the app reported 154 free passkey slots. PIV showed all four primary slots empty, OpenPGP reported version 3.4, the OATH list was empty and both OTP slot states rendered. No applet modification was requested. |
| Signed Mac app, first ML-DSA-44 registration | Failed | The beta was selectable after restart and after reconnect. All six algorithms were reported. The first ML-DSA-44 registration was declined after waiting for a touch. This attempt ended before sign-in. |
| Signed Mac app, owner-started ML-DSA-44 function test | Passed | The owner started the test from the function test panel in a fresh stateless session of the same signed RC4. The app reported successful registration, sign-in and local signature verification in 5.3 s on the beta, with touch confirmation and no PIN. |
| Signed Mac app, ML-DSA-65 and ML-DSA-87 function tests | Not tested | Selection was available. Neither algorithm was exercised in this package. |
| RC4 packages on Windows and Linux with the beta | Not tested | Hardware checks remain open on both platforms. |
| Source fix, macOS HID resource comparison | Passed | In separate processes, 32 open/close cycles on the beta left 32 native clients with the transport used by RC4 and zero with the corrected transport. Neither run requested a touch or a PIN. |
| Source fix, repeated FIDO reads | Passed | Each cycle enumerated the same beta, performed CTAPHID INIT, checked the AAGUID and six-entry algorithm list with getInfo, then closed the device. The previous transport left 32 clients after 32 cycles. With the fix, all 2,048 reads succeeded. The client count was zero at 128, 512, 1,024, 1,536 and 2,048 cycles. This accelerated test covered the transport in a separate process. |

### First Mac package of the resource fix

The ad-hoc [PR build at f0b6192](https://github.com/FiraSenax/KeyMelier/actions/runs/47654290798)
ran in a separate profile with the same two keys. Its archive digest and build
commit matched the CI artifact. All 66 packaged startup checks passed.

| Test | Result | Observation |
|---|---|---|
| Initial detection and attestation signature | Passed | The beta appeared alongside the Nano. Its FIDO view listed the six algorithms and verified the packed attestation signature, request binding and AAGUID consistency. |
| Manufacturer trust chain | Not tested | The app could not establish the chain because the beta AAGUID was absent from MDS3. |
| HID client accumulation | Passed | Across 409 samples at 5-second intervals over 34 minutes, the process owned 0 to 2 clients. In a separate 2-minute comparison the RC4 count rose from 501 to 717. These counts include connections in use. |
| Continued availability of the beta | Failed | After about 18 minutes the beta appeared only in history, with the Nano still displayed. Both registry entries remained present. A separate single-attempt INIT probe received CHANNEL_BUSY while the app was running. The app retained a single client for the beta and the scanner thread was waiting during channel initialization. The underlying cause of the busy response remains open. |
| Bounded INIT in the subsequent source fix | Passed | The revised source returned DeviceBusy in 0.23 s on the same beta and released its client, both with the PR app running and immediately after it exited. A standalone single-attempt INIT also returned CHANNEL_BUSY immediately after exit. About 12 seconds later INIT and getInfo succeeded on the same USB connection. No replug was observed. Automatic recovery in the revised app remains to be verified. |
| Documented probe with the revised source | Passed | After the beta recovered, the commands below reproduced 32 retained clients after 32 reads with the RC4 tag (exit 1). The revised source completed 2,048 reads with all six expected algorithm IDs on every read and zero clients at every checkpoint (exit 0). No other scanner was running. |

### Mac package after the channel initialization fix

The ad-hoc [second PR build](https://github.com/FiraSenax/KeyMelier/actions/runs/47658841735)
used merge commit `024dbc960251cd041e34609f42c23590a4ef5f4c` with PR head
`cef302b`. The archive digest, signature integrity and build commit were
verified. All 66 local startup checks passed. During setup a second KeyMelier
instance unintentionally ran for about 25 seconds. The PR process logged 19
CTAP busy retries. After the extra process exited, both FIDO devices were
visible. Retrying the capability read restored the beta's algorithm selector.
The 34-minute measurement started with the PR app alone in a stateless profile.

| Test | Result | Observation |
|---|---|---|
| HID client accumulation | Passed | The 409 process-wide samples at 5-second intervals contained zero or one HID client, with a median of zero. A separate observer examined the two FIDO devices' registry children every 20 ms plus processing time. In 80,556 samples, at most one client per key and two in total belonged to the app. |
| Continued FIDO discovery | Passed | The observer counted 1,831 distinct clients for the beta and 1,611 for the Nano. Both had new clients in the last second. These are observations of client allocation. The app logged no busy retries during this interval. Switching between Passkeys, Overview and Key check succeeded at 18 minutes of process uptime. The overview showed 154 free slots on the beta. At the end both keys were selectable, the Nano showed firmware 5.7.4 and the beta showed firmware 6.0.0.beta.0 and all six algorithms. A separate getInfo after exit passed the model and algorithm checks. |
| Automatic recovery from persistent INIT busy replies | Not tested | The retry logs during setup do not identify the command or show that the INIT limit was reached. No persistent channel contention was observed in the isolated run. The source and simulated tests cover the retry limit and scheduling. |
| ML-DSA registration, sign-in and signature verification in this PR build | Not tested | ML-DSA-44 was selected. No function test was started from this window. |
| Connection to the beta's smart card reader | Failed | The macOS reader service logged a power-on failure during the brief overlap. PC/SC later reported `PRESENT` and `MUTE` with no answer to reset (ATR). After both apps exited a standalone shared `SCardConnect` returned `SCARD_E_NO_SMARTCARD` (0x8010000c). The Nano reported a 23-byte ATR and the beta still answered FIDO getInfo. The cause of the power-on error remains open. See the [PC/SC status definitions](https://pcsclite.apdu.fr/api/group__API.html). |

### Repeat the read-only macOS test

Connect the PQC Beta as the only FIDO device with USB ID `1050:0407`.
Quit KeyMelier and other FIDO scanners before starting. A concurrent scanner
caused a CTAPHID nonce mismatch during an earlier run. The probe checks the
connection path, model AAGUID and algorithm IDs on every read. It performs
CTAPHID INIT and getInfo without requesting a PIN or a touch. It counts
`IOHIDLibUserClient` entries belonging to its own PID in `ioreg`, first while
the device is open to check that the measurement works, then after closes.

From the repository root in the project's [Python environment](TESTING.md),
run the corrected transport through 2,048 cycles. The count should return to
its initial value at every checkpoint and the command should exit with 0.

```sh
python tools/check_macos_hid_lifetime.py --cycles 2048
```

For comparison, run the same probe against the source in the published RC4
tag using the same dependencies. The following commands create a temporary
copy without changing the checkout. On the affected Mac the RC4 probe reports
32 clients after 32 reads and exits with 1. The clients disappear when the
process exits. The published RC4 binaries are unchanged.

```sh
baseline=$(mktemp -d)
git archive v1.8.9-rc.4 keymelier_core | tar -x -C "$baseline"
mkdir "$baseline/tools"
cp tools/check_macos_hid_lifetime.py "$baseline/tools/"
python "$baseline/tools/check_macos_hid_lifetime.py" --cycles 32
```

## Signed 1.8.9-rc.5 package checks

On 2026-12-06 the [tagged build](https://github.com/FiraSenax/KeyMelier/actions/runs/47707879884)
at `da0da0cde4be2d7c915a7938878f422363703ac5` produced a draft prerelease.
The public update channels still offered 1.8.8 and 1.8.9-rc.4 during testing.
The 24 downloaded files matched their GitHub asset digests. The pinned Ed25519
key verified the checksum list for the RC5 tag, and all 22 listed files matched,
including `SOURCE_COMMIT.txt`. The SHA-256 of `SHA256SUMS.txt` was
`2c823fc1dce6b82d3f32721f78ed160f50a726f0ae52b07e32c9d6eb45dd2b82`.

| Package check | Result | Observation |
|---|---|---|
| macOS, arm64 | Passed | Developer ID, stapled notarization and Gatekeeper checks succeeded for the DMG and both copies of the app. The executable and signed resource manifest matched between the ZIP and mounted DMG. The app from the ZIP passed 66 startup checks on macOS 27.2.1, including software verification for all three ML-DSA parameter sets. |
| Windows, x64 | Passed | Authenticode checks passed for the installer, installed executable and uninstaller. The installed app reported the expected commit and RC tag in its build metadata. |
| Linux AppImages | Passed | Both images passed the startup tests across all 11 supported distribution and architecture combinations under Xvfb. The signed inventories for both architectures include PySide6 Essentials, Addons and Shiboken 6.12.1, WebEngine and PDF 6.12.1.140, and libbrotli1 1.1.0-2ubuntu0.1. |
| Existing updater, local files | Passed | Updater code from each of 1.8.8, RC3 and RC4 accepted the draft manifest, signature and four platform installers with locally supplied download responses. Each resulting file matched the draft. Live channel queries from those versions continued to offer the public releases above. |
| Public RC5 download through the updater | Not tested | Requires a published prerelease. |

### Upgrade from 1.8.8 and recovery of encrypted history

The following checks used disposable hosted runners, synthetic data generated
with 1.8.8, and the packages identified by the signed checksums of 1.8.8 and
RC5. The stable app migrated the four test entries before the upgrade. The
checks covered a restart, retention of the original history, the saved settings
and the sync device identifier. No physical key was attached to these runners.

| Upgrade check | Result | Observation |
|---|---|---|
| [macOS 15, arm64, signed DMGs](https://github.com/FiraSenax/KeyMelier/actions/runs/47709975857) | Passed | Replaced the app in the same directory. With the plaintext fixture moved aside, the RC5 window showed all four entries from the encrypted file. Restored the fixture, restarted, locked the dedicated test keychain and cancelled its unlock prompt. The app displayed the history warning and none of the four entries. The files were unchanged. After unlocking and restarting, all four entries returned. |
| [Windows Server 2022, x64, signed installers](https://github.com/FiraSenax/KeyMelier/actions/runs/47710413063) | Passed | Installed RC5 over 1.8.8. The window showed a saved label after upgrade and restart. Decrypting via Windows Credential Manager confirmed all four records. Simulating an unavailable provider produced a warning and preserved both history files and settings byte for byte. Restoring the native provider and restarting recovered the label. |
| Windows, missing history key | Passed | A separate job in the same Windows run started RC5 with an encrypted fixture and its plaintext backup in a clean profile. The native provider was available with no corresponding key. The app warned, withheld the label, left all three files unchanged and created no replacement key. Adding the matching test key to Credential Manager restored the label across two launches and allowed verification of all four encrypted records. A locked Windows desktop session remains untested. |
| [Ubuntu 24.04, x86-64 and arm64, AppImages](https://github.com/FiraSenax/KeyMelier/actions/runs/47710100810) | Passed | Replaced the AppImage in place on each native architecture. Both apps ran in an isolated X11 session with GNOME Keyring. Locked the collection and cancelled its unlock prompt. The history warning appeared, the test label disappeared and all three files stayed byte-identical. Unlocking the same collection and restarting restored the label. All four decrypted entries matched the fixture. |

### RC5 USB observations on macOS

These checks used macOS 27.2.1 on arm64, a PQC Beta with firmware
`6.0.0.beta.0` and a Nano with firmware `5.7.4`. The result in each row
applies to the specified build and devices. The registry observer sampled
HID clients owned by the test process under the selected FIDO interfaces
at 20 ms intervals plus processing time. A client count measures open
connections. The separate getInfo probe checks the replies.

| Build and operation | Result | Observation |
|---|---|---|
| Source at `32acc8e`, PQC Beta | Passed | All 2,048 getInfo cycles returned the expected AAGUID and six algorithms. Zero HID clients remained at each checkpoint. With the beta's reader unavailable and passkeys locked, a read without unlocking reported both missing areas, identified passkeys as locked and kept the device connected. |
| [Mac PR artifact](https://github.com/FiraSenax/KeyMelier/actions/runs/47701778631), reader and algorithm selection | Passed | The Mac job produced an ad-hoc app at merge commit `3ffe694` with PR head `73b5bcd`. The overall run failed on a Linux source download, corrected before tagging. The beta showed an unavailable reader with a retry button, and the Nano appeared without that warning. Each ML-DSA selection showed its own untested status. No function test was started. |
| Same PR artifact, HID client counts | Passed | In 100,331 samples over 45 minutes, at most one client per key and two in total were present. The observer counted 2,283 distinct beta clients and 2,062 Nano clients. |
| Same PR artifact, two keys present for 45 minutes | Not tested | At about 43 minutes the beta disappeared from the USB registry and macOS logged a lost hardware connection. The app moved it to history and continued scanning the Nano. The cause of the disconnect is unconfirmed. |
| Signed RC5, Nano function test selector | Passed | The app displayed firmware 5.7.4. ES256, EdDSA and ES384 each showed their own untested status on selection. No signature was requested. |
| Signed RC5, Nano polling for 45 minutes | Passed | All 104,092 samples found the Nano. The observer counted 2,311 distinct clients, at most one at a time. The last new client appeared at 2,699.44 s. After 45 minutes the Overview tab opened and showed five available areas. After the app exited it owned no HID clients. An independent INIT and getInfo returned the three expected algorithms and released its client. |
| Signed RC5, beta and Nano together for 45 minutes | Not tested | The beta was absent from the USB registry throughout the signed run. |
| Signed RC5, beta reader after reconnect | Not tested | Requires the beta to return to the USB registry. Check PIV, OATH, OTP and OpenPGP on the same connected key. |
| Signed RC5, ML-DSA-44, -65 and -87 on the beta | Not tested | For each algorithm use the function test with both touches. Record registration, sign-in and local signature verification separately for each selection. The signed RC4 result for ML-DSA-44 belongs to the earlier package. |
| RC5 packages on Windows and Linux, physical PQC Beta | Not tested | Requires hardware on the respective hosts. |

## Matrix

| Operating system + version | KeyMelier (version/commit) | Key model | Firmware | Detection | Read functions | Cancel + reconnect | Result | Date, notes |
|---|---|---|---|---|---|---|---|---|
| macOS 27.2.1, arm64 | 1.8.9-rc.5 signed / da0da0c | YubiKey Nano | 5.7.4 | Passed | Not tested | Not tested | Passed for detection and prolonged polling | 2026-12-06 – The Nano remained present for 45 minutes with at most one FIDO client. The app showed its firmware and three algorithms. The separate getInfo probe after exit succeeded. PIN-assisted reads and signatures remain open. |
| macOS 27.2.1, arm64 | 1.8.9-rc.5 signed / da0da0c | YubiKey PQC Beta | 6.0.0.beta.0 | Not tested | Not tested | Not tested | Not tested | 2026-12-06 – The beta left the USB registry during the preceding PR test and was absent throughout the signed run. A two-key run, reader recovery and all three ML-DSA function tests remain open in RC5. |
| macOS 27.2.1, arm64 | 1.8.9-rc.4 signed / c7e4224 | YubiKey PQC Beta alongside YubiKey Nano | 6.0.0.beta.0 | Failed | Not tested | Not tested | Failed | 2026-12-06 – After initial detection the signed app accumulated 2,038 native HID clients and lost both connections. Relaunching restored detection. PIV, OATH, OTP and OpenPGP views loaded. The full PIN-assisted read remains open. After an initial declined registration, the owner completed ML-DSA-44 registration, sign-in and local signature verification in 5.3 s. ML-DSA-65 and -87 in this package remain open. |
| Windows | 1.8.9-rc.4 signed / c7e4224 | YubiKey PQC Beta | 6.0.0.beta.0 | Not tested | Not tested | Not tested | Not tested | Physical key tests in the signed Windows package are pending. |
| Linux | 1.8.9-rc.4 AppImage / c7e4224 | YubiKey PQC Beta | 6.0.0.beta.0 | Not tested | Not tested | Not tested | Not tested | Physical key tests in both release AppImages are pending. |
| macOS 27.2.1, arm64 | 1.8.9 source / 358e870 + PQC changes | YubiKey PQC Beta | 6.0.0.beta.0 | Passed | Passed for FIDO2, PIV, OATH, OpenPGP and OTP status on the second port. | Not tested | Passed for PQC workflows over USB | 2026-12-06 – ML-DSA-44/65/87 in FIDO2, Chrome and PIV. ML-KEM-512/768/1024 in PIV with the standalone Yubico SDK. KeyMelier read and exported all six PIV certificate types. Verified cleanup of test passkeys and slot 95. Manufacturer trust chain and signed package Not tested. The first USB port returned an OTP permission error and later a CCID power-on error. The cause remains unresolved. The second port passed both OTP status paths. |
| macOS 27.2.1, Apple M1 | 1.8.9-rc.3 / 9f22b78a97339e7bc6e1acad0a1a05942100b90d | YubiKey 5 Series with NFC (Consumer Profile) | 5.8.0 | Passed (owner app observation) | Passed (settings unlock, separate Read key unlock, then Passkeys without further PIN or error) | Not tested on RC3 | Passed (read-after-settings workflow only; partial coverage) | 2026-11-15 – owner performed the sequence with only this key connected, within five minutes. Installed app metadata independently verified. No setting changed; no PIN/account data recorded. Earlier RC2 ambiguity remains historical; other lifecycle/UV workflows are separate. |
| macOS 27.2.1, Apple M1 | 1.8.9-rc.3 / 9f22b78a97339e7bc6e1acad0a1a05942100b90d | FEITIAN K33 (owner identified), USB 096e:0866 | Not confirmed | Passed (owner app observation) | Passed (Read key with PIN, then Passkeys: 0 stored / 128 free, no error) | Not tested | Passed (installed empty-store workflow only; partial coverage) | 2026-11-15 – owner observation in installed signed RC3; app build metadata independently verified. No PIN/account data recorded. Other key functions and lifecycle cases remain separate. |
| macOS 27.2.1, Apple M1 | 1.8.9-rc.3 / 9f22b78a97339e7bc6e1acad0a1a05942100b90d | FEITIAN BioPassFIDO2, USB 096e:085d (casing model unconfirmed) | Not confirmed | Passed (owner app observation) | Passed (Read key with PIN, then Passkeys: 0 stored / 128 free, no error) | Not tested | Passed (installed empty-store workflow only; partial coverage) | 2026-11-15 – owner observation in installed signed RC3; separate device from K33. App build metadata independently verified. Other key functions and lifecycle cases remain separate. |
| macOS 27.2, Apple M1 | 1.8.9 source / 56147c103a5d32b77914988d60fd89494c6d6ac8 | FEITIAN K33 (owner identified), USB 096e:0866 | Not confirmed (HID version 1.0.1) | Passed (getInfo after owner replaced USB cable) | Passed (corrected empty passkey store read; PIN-assisted fingerprint list at c1a011a) | Passed (pre-cancel only); physical reconnect during an operation Not tested | Passed (listed source-probe workflows only; partial coverage) | 2026-11-15 – isolated read-only source harness, owner-entered PIN; one fingerprint listed, 0 passkeys/128 free slots, retries 8 to 8. Initial empty-store failures reproduced and corrected. Legacy local scope separation; management UV tokens Not supported. No reset, enrollment, credential or setting changes; signed package/UI acceptance remains open. |
| macOS 27.2, Apple M1 | 1.8.9 source / 56147c103a5d32b77914988d60fd89494c6d6ac8 | FEITIAN BioPassFIDO2, USB 096e:085d (casing model unconfirmed) | Not confirmed (HID version 1.0.1) | Passed (getInfo) | Passed (corrected empty passkey store read; PIN-assisted fingerprint list at c1a011a) | Passed (pre-cancel only); physical reconnect during an operation Not tested | Passed (listed source-probe workflows only; partial coverage) | 2026-11-15 – AAGUID 77010bd7; separate device from K33. Isolated read-only source harness, owner-entered PIN; one fingerprint listed, 0 passkeys/128 free slots, retries 8 to 8. Initial empty-store failures corrected. Management UV tokens Not supported. No reset, enrollment, credential or setting changes; signed package/UI acceptance remains open. |
| macOS 27.2, Apple M1 | 1.8.9-rc.2 / c42768c68bc0434ec73a290e2bcda545e3e70605 | YubiKey 5 Series with NFC (Consumer Profile) | 5.8.0 | Passed (installed app, initial connection and reconnect) | Passed (passkey list, separate settings unlock, passkeys after settings; Read key with active token and explicit unlock after expiry) | Passed (unsubmitted PIN cancellation preserves 8 retries; disconnect preserves known data; reconnect requires fresh unlock) | Passed (listed workflows only; partial coverage) | 2026-11-14 – owner enters PIN locally; app UI observed directly. Read after more than 300 seconds requires unlocking. No reset or PIN/settings/passkey change. Fingerprints Not supported on this key; in-flight unplug, waiting UV cancellation and other platforms remain untested. Earlier source-probe PIN rejections remain recorded separately above. |
| macOS 27.2 (owner-reported), Apple M1 | 1.8.8-rc.8 / 8544da222f34db55a25e34c0e497d8485bf0e683 | YubiKey (exact variant not reported) | 5.2.7 | Passed (start and detection, owner-reported) | Passed (Read key, owner-reported; individual areas not recorded) | Passed (PIN cancellation preserves retries; native reset cancellation, reconnect invalidates stale consent, fresh Read key, new consent after disarming) | Passed (listed workflows only; partial coverage) | 2026-11-06 – owner also confirmed OATH clipboard expiry after 35 seconds and preservation of different/identical text recopied in TextEdit. Correct reset target/action; offered Enter/Escape/close paths cancel. No actual reset performed. Other clipboard managers and public certificate copies not tested. See WINDOWS_QA_RC8.md. |
| Windows 11 Pro 10.0.26300 (x64) | 1.8.8-rc.7 / e6b4217580f72a29931ba300cce2d8578db33363 | YubiKey 5 Series with NFC | 5.2.7 | Passed (model/firmware observed) | Passed (synthetic OATH account creation and code copy, owner-reported) | Not tested | Passed (OATH rendering, clipboard and test-account deletion; partial coverage) | 2026-11-05 – literal markup/quotes in the test name; code expiry after 35 seconds, different and identical Notepad recopy preserved, subsequent public AAGUID copy preserved. Native deletion identified the test account; only that account was removed. Other PIV/OpenPGP/OTP workflows not tested. |
| Windows 11 Pro 10.0.26300 (x64) | 1.8.8-rc.7 / e6b4217580f72a29931ba300cce2d8578db33363 | TOKEN2 PIN Plus Security Key Series | 0.1.0 (same test key as RC5) | Passed (owner-reported packed attestation, all seven checks; chain valid to token2.com) | Passed (Read key with existing PIN after rejected stale consent) | Passed (reset consent Enter/Escape/close; reconnect invalidates old consent; fresh request requires new confirmation) | Passed (listed workflows only; partial coverage) | 2026-11-05 – owner supplied complete attestation output. Native reset dialog names correct action/target, cancels safely, rejects acceptance after disconnect/reconnect, and requires a new confirmation after disarming. No actual RC7 reset performed. See WINDOWS_QA_RC7.md; other application/upgrade/clipboard checks remain separate. |
| Windows 11 Pro 10.0.26300 (x64) | 1.8.8-rc.5 / 3cd4a48976518ff9c8b92f0f5ed4f3508a3ddebe | Feitian K33 (owner identification); USB BioPassFIDO2 | Not reported (CTAP raw value 0) | Passed (CTAP detection; PIN-assisted attestation Passed) | Passed (Read key with PIN, owner-reported; individual areas not recorded) | Not tested | Passed (PIN-assisted attestation and reading; partial coverage) | 2026-11-05 – native getInfo observed; owner supplied installed app result: all seven attestation checks Passed, packed format, valid chain to Feitian FIDO Root CA and certificate AAGUID matches model. Owner also confirmed Read key with PIN completes without errors. No PIN/account data recorded. Fingerprint route and cancellation/reconnect remain untested. |
| Windows 11 Pro 10.0.26300 (x64) | 1.8.8-rc.5 / 3cd4a48976518ff9c8b92f0f5ed4f3508a3ddebe | TOKEN2 PIN Plus Security Key Series | 0.1.0 | Passed (model/firmware shown); RC5 attestation Unverified | Passed (Read key on empty key, owner-reported; individual areas not recorded) | Passed (reconnect only, owner-reported); cancellation Not tested | Passed (reset, new PIN, reconnect and read only; partial coverage) | 2026-11-05 – observed installed RC5 UI; EXE hash matches published RC5. Owner reports successful reset, new PIN setup, unplug/replug and Read key with new PIN. RC5 attestation reports an unverified chain; the legacy-root false negative is corrected for RC6 and passes an offline evidence recheck. Cancellation and stale-confirmation rejection remain untested. See WINDOWS_QA_RC5.md; no full hardware sign-off. |
| macOS (version not recorded) | 1.8.6 candidate (exact commit not reported) | Two keys, models not recorded | not recorded | Not tested | Not tested | Not tested | Passed (general use reported; individual checks not recorded) | 2026-10-26 – project owner reports running 1.8.6 on the Mac with two connected keys: looks good. No model, firmware or per-function results supplied; not a full hardware sign-off. |
| Windows (version not recorded) | 1.5.0 | not recorded | not recorded | Passed | Not tested | Not tested | Passed (installation and start only) | 2026-09-27 – reported by the project owner: Windows build installed with the installer and working. No details about key or functions recorded. |
| macOS + Windows (versions not recorded) | 1.6.0 | – | – | – | – | – | Passed (sync between two computers) | 2026-09-27 – reported by the project owner: sync Mac ↔ Windows set up and working. Not a key test. |
| macOS (version not recorded) | development state 1.3.1 | YubiKey with FIDO 2.0 (shown as "YubiKey OTP+FIDO+CCID") | not recorded | Passed | Passkey search: Passed (70 sites asked, 4 with passkeys) | Not tested | Passed (search) | 2026-09 – diagnostic run during development (local log). App version not exactly known; a hint only. |
| macOS 14/15 | 1.7.0 or newer | YubiKey 5 (FW 5.7) | | Not tested | Not tested | Not tested | Not tested | |
| macOS 14/15 | 1.7.0 or newer | YubiKey 5 (FW 5.1/5.2, FIDO 2.0) | | Not tested | Not tested | Not tested | Not tested | Passkeys by search only |
| macOS 14/15 | 1.7.0 or newer | YubiKey Bio | | Not tested | Not tested | Not tested | Not tested | Check fingerprint instead of PIN |
| macOS 14/15 | 1.7.0 or newer | Token2 (PIN+ / FIDO2.1) | | Not tested | Not tested | Not tested | Not tested | |
| macOS 14/15 | 1.7.0 or newer | Feitian (ePass/BioPass) | | Not tested | Not tested | Not tested | Not tested | |
| Windows 11 | 1.7.0 or newer | YubiKey 5 (FW 5.7) | | Not tested | Not tested | Not tested | Not tested | App starts with administrator rights |
| Windows 11 | 1.7.0 or newer | YubiKey 5 (FW 5.1/5.2, FIDO 2.0) | | Not tested | Not tested | Not tested | Not tested | |
| Windows 11 | 1.7.0 or newer | Token2 (PIN+ / FIDO2.1) | | Not tested | Not tested | Not tested | Not tested | |
| Windows 10 | 1.7.0 or newer | any FIDO2 key | | Not tested | Not tested | Not tested | Not tested | |
| Containers: Ubuntu 24.04/26.04, Debian 13, Fedora 43, openSUSE Leap 16.0 (x86_64 + aarch64), Arch Linux (x86_64); Xvfb, no USB | 1.8.0 candidate | – | – | – | – | – | Passed (AppImage starts, self-test 46 checks, 11 of 11 combinations) | 2026-09-27 – automated start test on native CI runners (Build run 36342999686, CI job linux-compat), without a key, USB, Wayland or a real desktop. Not a hardware result. |
| Ubuntu 24.04 (GNOME, Wayland) | 1.8.0 or newer | YubiKey 5 (FW 5.7) | | Not tested | Not tested | Not tested | Not tested | AppImage; check access without the udev rules (systemd) |
| Ubuntu 24.04 (GNOME, Wayland) | 1.8.0 or newer | Token2 (PIN+ / FIDO2.1) | | Not tested | Not tested | Not tested | Not tested | Authenticator/OpenPGP/PIV need pcscd |
| Fedora (KDE Plasma) | 1.8.0 or newer | any FIDO2 key | | Not tested | Not tested | Not tested | Not tested | Sync with KWallet (Secret Service) |
| Debian 12 / older distribution | 1.8.0 or newer | any FIDO2 key | | Not tested | Not tested | Not tested | Not tested | Does the AppImage start at all (built on Ubuntu 24.04)? Udev rules from the AppImage |
| Raspberry Pi OS 64-bit (aarch64) | 1.8.0 or newer | any FIDO2 key | | Not tested | Not tested | Not tested | Not tested | ARM64 AppImage |

Open combinations are all rows marked **Not tested**. Add rows for further
models; for an update test write "update from x.y" in the notes (procedure
in TESTING.md).
