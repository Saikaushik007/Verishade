# Cross-Source Intelligence

VeriShade Phase 4 adds opt-in public web image discovery. The first provider is
Google Cloud Vision Web Detection, called with the saved 1200-pixel JPEG
investigation preview. The uploaded original is not retained or sent by this
feature. The provider returns full matches, partial matches, pages containing
matches, visually similar images, web entities, and best-guess labels. VeriShade
preserves those categories; it does not treat provider ranking as authenticity.

## Provider research and limits

Google's documented API accepts local image bytes and returns the match groups
listed above. Application Default Credentials authenticate calls. The Vision
API and billing must be enabled in the selected Google Cloud project.

As reviewed 2026-12-02, Cloud Vision Web Detection pricing lists the first 1,000
units each month as free, then USD $3.50 per 1,000 units from 1,001 through
5,000,000; projects and currencies may have different applicable SKUs and
charges. The API is billed per image request. VeriShade does not retry a
provider request automatically. Use project quotas and billing alerts. See the
[official pricing page](https://cloud.google.com/vision/pricing).

Google's online Vision operations process image bytes in memory rather than
persisting them to disk, and its data usage policy says uploaded content is not
used to train or improve Vision. Google does log limited request metadata.
Investigators still must explicitly consent for every new search. See Google's
[Vision API data usage FAQ](https://docs.cloud.google.com/vision/docs/data-usage).

TinEye MatchEngine is not a public-web search provider: it searches the
customer's own indexed image collection. The MatchEngine page currently lists a
Starter plan at USD $200/month for up to 5,000 indexed images and 1,000 searches,
with additional usage charges; larger plans are also listed. It requires a
separately provisioned private collection and account, neither of which is
configured here, so no TinEye adapter is enabled. See
[TinEye MatchEngine](https://services.tineye.com/MatchEngine).

Brave's Image Search API accepts a text query and returns indexed images; its
documented endpoint does not accept an uploaded image for reverse matching, so
VeriShade does not use it as a reverse-image substitute. No search-engine pages
are scraped. No page URL or result image URL is automatically fetched. Google
does not provide reliable publication dates or page descriptions in the Web
Detection result; those fields remain unknown instead of being guessed.

## Enable Google Web Detection

Discovery is disabled by default. Install dependencies from the backend folder:

```powershell
python -m pip install -r requirements.txt
```

Configure a Google Cloud project with billing and the Vision API enabled, then
configure Application Default Credentials. For local development, Google
documents `gcloud auth application-default login`; a service account can be
used for a deployed service. Keep credentials outside source control and never
send the credential file to the browser.

```powershell
$env:VERISHADE_WEB_DISCOVERY_ENABLED = 'true'
$env:VERISHADE_WEB_DISCOVERY_PROVIDER = 'google_vision'
$env:GOOGLE_CLOUD_PROJECT = 'your-project-id'
# Optional when not using another Application Default Credentials source:
$env:GOOGLE_APPLICATION_CREDENTIALS = 'C:\secure\google-vision-service-account.json'
```

For Docker, the `GOOGLE_APPLICATION_CREDENTIALS` path must exist inside the
container (mount it read-only with a local Compose override); a host path alone
is not visible inside the container. On Google Cloud, prefer the workload's
attached identity instead of a key file. Start the application with
`docker compose up --build` after configuring the provider.

The package pin is `google-cloud-vision==3.16.0`. Google Cloud's documented
request input is the `Image(content=...)` image-bytes form. The SDK call has a
20-second deadline, and no more than two discovery calls run concurrently.
Timed-out native work cannot be forcibly killed by Python, so its concurrency
slot stays reserved until the call returns.

## Privacy and consent

The results panel shows the selected provider and an external-processing and
potential-charge notice. The investigator must check the consent box before
`POST /api/v1/discovery/{id}/run` can submit image bytes. Only the stored resized
JPEG preview is sent. The investigator's optional claim text is kept for local
context comparison and is not sent to Google. API keys and credentials remain
server-side.

Google result URLs are treated as untrusted display data. VeriShade does not
request those URLs, download images, follow redirects, or scrape page content,
so no server-side URL fetch path is exposed. Unsafe URL schemes and local IP or
local-domain targets are rejected from normalized results. Source-page links
open only from an investigator click and use HTTPS links in the interface.
Stored search results can be deleted with `DELETE /api/v1/discovery/{id}`.

All discovery routes require an authenticated VeriShade session, strict investigation
ownership verification, CSRF + Origin validation on state-changing requests, and
per-request explicit consent. Billable live searches additionally require an
account with verified email, administrator discovery approval, or `analyst`/`admin`
role, and enforce both per-user and global project daily quotas via atomic Redis
Lua scripts (failing closed if quota enforcement is unavailable in production).

## Result interpretation

The stored state is `disabled`, `enabled`, `running`, `completed`,
`unavailable`, or `failed`. A completed result retains the provider identity,
execution/retrieval times, source titles and domains, full/partial/similar
match categories, and provider entities/labels. Result pages show publication
and modification dates as unknown unless a provider supplies them. The current
Google response usually supplies neither. VeriShade does not infer an image's
capture date from a page date.

The timeline distinguishes source publication/modification dates from the
VeriShade retrieval time. It uses the wording “earliest discovered appearance
among available dated search results.” A missing date remains unknown; a
provider search does not prove the first appearance or cover the entire web.

Context comparison uses only the investigator's optional claim and the
provider-returned page title/description fields. A named-term difference is a
review cue, not a contradiction finding. No page body is fetched. Different
captions can reflect historical reporting, illustration, or legitimate reuse.
The cross-source evidence groups keep matching pages, possible context cues,
uncertain visual similarities, and missing information separate. Discovery
results do not change VeriShade's authenticity score.

## API

All paths use `/api/v1`:

* `GET /discovery/config` — enabled flag, selected provider, disclosure, and
  current availability message.
* `GET /discovery/{id}` — complete stored discovery response and status.
* `POST /discovery/{id}/run` — explicitly run discovery. JSON body:
  `{"consent_to_external_processing": true, "investigator_claim": "..."}`.
  `force_refresh: true` explicitly bypasses a completed-result cache.
* `GET /discovery/{id}/sources` — matching source-page records.
* `GET /discovery/{id}/timeline` — dated source records and retrieval time.
* `GET /discovery/{id}/context` — claim comparison and cross-source evidence.
* `DELETE /discovery/{id}` — remove stored external discovery results and their
  cross-source correlation group.

GET routes never trigger a search. Completed results are reused for the same
provider unless `force_refresh` is explicit. Editing the investigator claim on
a cached result only re-runs local context comparison and does not call the paid
provider again. MongoDB compare-and-set state prevents duplicate concurrent
searches for an investigation. Provider rate limits and errors are returned as
sanitized failure codes; no automatic paid retries are performed.

## Tests

From `backend`:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q app tests
```

Provider tests use a documented Google Web Detection response fixture in
`tests/fixtures/discovery/`. Unit tests inject the provider adapter to exercise
normalization, consent, empty and varied match groups, duplicate pages, timeout,
rate limits, credentials-unavailable states, and invalid responses without
making external calls. API integration tests use an in-memory Mongo substitute
to verify upload, consent, cached results, correlation, endpoints, deletion,
and PDF output. Live provider integration tests are not run automatically and
require a configured project and explicit investigator consent.

## Known limitations

* Google searches its own changing index, not the entire web. A no-result search
  does not prove no earlier appearances exist.
* The current API result does not provide publication dates or page descriptions
  for matching pages. VeriShade leaves these unknown and does not crawl pages.
* No live Google call was run during development because no user project,
  credentials, or paid request authorization were supplied. The documented
  response fixture verifies the complete normalization-to-report path.
* No TinEye private index is configured. Account and collection provisioning
  are required before that adapter could be added.
* Live Google Cloud Vision calls require a configured Google Cloud project,
  Application Default Credentials, an approved/verified investigator account, and
  available daily quota. In production, Redis must be reachable or billable
  external discovery fails closed.
