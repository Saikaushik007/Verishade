# C2PA provenance verification

VeriShade uses the official `c2pa-python` bindings (pinned to 0.39.0, based on
`c2pa-rs` 0.92.0) to read and validate embedded Content Credentials. The SDK
parses the manifest store, selects the active manifest, verifies signatures and
asset bindings, and returns its validation results. VeriShade does not infer a
valid signature from manifest presence.

## Setup and configuration

Install the backend dependencies, including the native SDK wheel:

```powershell
python -m pip install -r backend/requirements.txt
```

For the complete local application with MongoDB, Redis, API, and the frontend,
run from the repository root:

```powershell
docker compose up --build
```

Then open `http://localhost:5173`; the API is at `http://localhost:8000` and
its health route is `/health`. Without Docker, start MongoDB and Redis first,
install backend requirements, run `uvicorn main:app --reload` from `backend`,
then run `npm install` and `npm run dev` from `frontend`.

The SDK publishes wheels for Windows x64/ARM64, Linux x64/ARM64, and macOS
architectures. Docker installs it from the same requirements file. The upload
limit remains 25 MB. Verification has a 12-second response deadline and at most
two concurrent SDK calls. A timed-out native call cannot be forcibly stopped by
Python; its concurrency slot remains reserved until the call exits.

By default, VeriShade uses the SDK trust configuration and does not fetch
remote manifests or make OCSP requests. Set an explicit PEM trust-anchor bundle
when the deployment has a defined local trust policy:

```powershell
$env:VERISHADE_C2PA_TRUST_ANCHORS_FILE = 'C:\secure\verishade-trust-anchors.pem'
```

The file contents are passed to the SDK and are never returned by the API. Do
not put private keys in this file. A signer is marked trusted only when the SDK
returns its `Trusted` validation state under that configuration. Revocation
status is not checked online by default; expired/revoked statuses are shown
when the validator reports them from available evidence.

## Formats and states

Enabled media types: JPEG, PNG, WebP, GIF, MP4, QuickTime MOV, WebM, MP4 audio,
MPEG audio, WAV, and PDF. The upload pipeline first identifies the file type
from its content and rejects a file whose extension and content disagree.
DOCX is accepted by the general scanner but is currently an unsupported C2PA
format in this integration. SDK support can vary by release and container
profile; a format listed here can still be unprocessable for a particular file.

The stored `provenance.state` is one of: `no_manifest`,
`remote_manifest_unavailable`, `manifest_detected`,
`manifest_validation_failed`, `asset_binding_failure`,
`valid_signer_untrusted`, `valid_trust_unestablished`, `trusted_signer`,
`certificate_expired`, `certificate_revoked`, `unsupported_format`,
`verification_timeout`, or `verification_unavailable`.
The state keeps cryptographic validity, signer trust, and content binding
separate. Missing credentials are neutral. C2PA validates declared records and
their relationship to signed bytes; it does not establish factual truth or
prove all editing was disclosed.

Remote manifest fetching and OCSP are disabled to avoid SSRF and sending an
uploaded asset or its embedded URLs to external services. A remote-only
manifest is reported as not verified. Certificate validity, revocation, or
timestamp details appear only when returned by the offline SDK validation.

## API

All routes use the `/api/v1` prefix:

* `GET /provenance/{investigation_id}` — complete stored provenance summary.
* `GET /provenance/{investigation_id}/manifest` — active manifest identity,
  signer summary, assertions, and ingredients.
* `GET /provenance/{investigation_id}/timeline` — only declared actions and
  signing-time records present in the manifest.
* `GET /provenance/{investigation_id}/validation` — SDK validation state,
  signer trust, binding result, validation codes, and limitations.

The upload response and investigation detail response also include a
`provenance` object. These values are stored with the investigation. The
original uploaded file is not retained by the existing application.

## Tests

Run backend unit and API integration tests from `backend` after installing
requirements:

```powershell
python -m unittest discover -s tests -v
```

`tests/fixtures/c2pa/` includes two unchanged upstream C2PA Python SDK test
images: one unsigned JPEG and one manifest-signed JPEG using an upstream test
signer. Tests use the real SDK to verify absence, signature validation with an
untrusted signer, and a content-byte mutation that triggers binding failure.
The fixtures' upstream license and attribution are in that directory.

Trust-anchor acceptance, live OCSP/revocation checks, expired production
credentials, all malformed/multi-manifest combinations, and native-call timeout
behavior are not covered by local genuine fixture assets. Do not interpret
their absence as a passing check. The SDK report is bounded before storage and
does not expose raw certificate chains or remote URLs.

## Compatibility note

The pinned binding was selected from the official SDK release line and is not
claimed to implement every part of the latest C2PA specification. The SDK's
returned `specVersion`, manifest fields, and validation codes are preserved as
reported. Upgrade the pin only after rerunning the genuine fixture suite and
reviewing the official release notes and supported-format list.
