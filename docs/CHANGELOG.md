# Pharos Changelog

## 270102104956.0.0 - 2027-01-02

- Signing out now ends only the session that drew the page. If somebody else has signed in to the same browser since, an old Fleet page can no longer sign that person out (PHAROS-371).
- The beacon keeps its reference clone of the configuration repository small, starts it afresh when it grows too large, and removes only a clone it made itself. Before, the clone could fill the container's 32 MB of temporary space, and the container then counted as unhealthy although its reports arrived (PHAROS-372).

## 261222071525.0.0 - 2026-12-22

- Hiding and unhiding a host now counts only for the person whose page it is: if somebody else has signed in to the same browser since, the server refuses the click and nothing is hidden or shown for them. The host menu tells you when it continues further down, the note about a failed refresh stays clear of the control you are using, and the minute refresh keeps the service section you had reached. A copy that fails late no longer moves your focus (PHAROS-367).

## 261221205824.0.0 - 2026-12-21

- Hidden hosts tell more of the truth: an always-on host that went offline is flagged as a contact problem rather than grey like a sleeping laptop, and a hidden host whose CVE status cannot be checked still counts as can't-check. Operators can still unhide hosts that are no longer in inventory. A damaged visibility file is reported with its path and cause, and keyboard focus stays on the right hidden host across the minute refresh (PHAROS-367).

## 261220143148.0.0 - 2026-12-20

- Each host on Fleet has a ⋯ menu: open the host, jump to its services or the CVEs on its watchlist, copy its link or an available IP address, or hide it from Fleet. Hiding moved from the eye icon into this menu; without JavaScript a small fallback still offers it. The menu stays put and in view on short screens, survives the minute refresh, and keeps your focus and place. If copying is blocked, the menu says so and selects the value for you to copy (PHAROS-369).
- Release image: Debian snapshot 20261220T060000Z and `libexpat1` pinned to 2.5.0-1+deb12u6 (CVE-2026-113351, CVE-2026-115506, CVE-2026-117610, CVE-2026-118370, CVE-2026-137992, all HIGH), which the image scan reported on the first build of this release (PHAROS-369).

## 261219051601.0.0 - 2026-12-19

- Fleet stays live while you search or look at Hidden hosts: the minute refresh now updates the page in place, keeping the search, its cursor, open sections, your Hidden hosts choice and the scroll. If a refresh fails, a notice says the status may be out of date until the next one succeeds; a change of sign-in or release asks for a reload instead (PHAROS-367).

## 261218163842.0.0 - 2026-12-18

- Release history is back: a History control beside the version opens a dialog with the running version, build, scheme, channel and sequence, the release details download and this changelog. Clicking the version still copies it. The history had been removed by accident in 261031155226.0.0 (PHAROS-368).

## 261217205606.0.0 - 2026-12-17

- Fleet: signed-in operators can hide a host from Fleet totals, groups and the host switcher, and unhide it from "Hidden hosts" or by search; the collapsed summary still flags hosts without contact, with service alerts or with critical CVEs. Monitoring, direct links, reports, the watchlist and machine APIs are unchanged. Stored per operator in `<PHAROS_DB>.visibility.json` (back it up with the store); older releases ignore the file (PHAROS-366).

## 261217095242.0.0 - 2026-12-17

- Fleet layout: service groups keep together and balance across rows, each group carries a mark with a section tooltip, and service strips sit in a quiet inset panel; host navigation, the phone list and keyboard paths are improved. Metadata separators stay with the preceding word on every platform font (PHAROS-364).
- The Fleet page is rendered once and, if its size passes 7/8 of the rendered-response limit, rendered again without group marks and tooltips; service states, service links and notes are always kept. Fleets whose compact page still exceeds the 8 MiB limit fail as before; PHAROS-365 tracks a real page-size design (PHAROS-364).
- On expiry of a host's service report while a search is active, the held layout height is released on the next search edit (PHAROS-364).

## 261216105534.0.0 - 2026-12-16

- Release image: Debian snapshot 20261216T060000Z, for `login` and `passwd` 1:4.13.1+dfsg1-0+deb12u1 (CVE-2026-150246, HIGH), which the image scan reported on the first build of this release (PHAROS-358).
- Rotate a beacon token without a gap: an operator stages the SHA-256 of a host's next token in a root-owned file named by `PHAROS_BEACON_TOKEN_ROTATION_FILE`. Reports accept the current and the staged token until the first report with the staged one makes it the host's only token, after which the old token answers 401. The file holds hashes only; a missing file stages nothing, an unsafe or malformed one stages nothing for any host, and staging never adds a host (PHAROS-358).

## 261215190914.0.0 - 2026-12-15

- Release image: base `debian:bookworm-slim` of 2026-11-24 and Debian snapshot 20261215T120000Z, with packages already in the base image upgraded from it. This fixes 18 HIGH findings in `apt`, `util-linux`, `glibc`, PAM, `zstd` and `zlib` (among them CVE-2026-109518, CVE-2026-53613, CVE-2026-136270, CVE-2025-6020, CVE-2026-124851 and CVE-2026-85091) that the image scan reported on this release (PHAROS-362).
- Fleet shows each host's service lights beside the watched CVE results; selecting a host opens its service groups, status labels and watched counts, with keyboard navigation between hosts. The receiver accepts beacon reports v4 through v8; a beacon keeps sending v7 unless configured with `PHAROS_HOSTDASH_FILE`. Expired service evidence loses its colours, and local board links come only from server configuration (PHAROS-359).
- Update OpenID Connect to 4.1.0, `serde_json` to 1.0.157 and `url` to 2.5.9 for the dependency audit; allow the 14 exact second versions the new OpenID Connect tree brings, each with its reason (PHAROS-360, PHAROS-361 tracks their removal).
- Accept RUSTSEC-2026-0543 with its reason in `deny.toml`: `chrono` is flagged unmaintained, with no vulnerability, and arrives only through OpenID Connect and OAuth2 for ID-token timestamps (PHAROS-354).
- Accept `PHAROS_OPERATOR_TOKEN=<token>` in the CLI operator token file and prefer a non-empty `PHAROS_OPERATOR_TOKEN` environment value over the file (PHAROS-353).

## 261031180823.0.0 - 2026-10-31

- Release image: Debian snapshot 20261031T120000Z, for `libbrotli1` 1.0.9-2+deb12u1 (CVE-2026-111497, CRITICAL) and `libssl3` and `openssl` 3.0.22-1~deb12u2 (CVE-2026-84782, HIGH). The release scan refused the 261031155226.0.0 candidate on these; 261031155226.0.0 was never published and stays in the history at sequence 28 (PHAROS-345).
- Pharos 2: a small, read-only fleet view for CVE handling and updates. Pharos reports state and never changes a host; configuration management does the work and Pharos confirms when it is done. The earlier, larger product ends at tag `v261022144327.0.0`, which stays the reference and the rollback for everything removed (PHAROS-336).
- Remove onboarding, providers and provisioning, guarded host actions, alerts, the backups, map and host settings pages, Flow and Agora, the Janus, Paimos and Aeon integrations, machine-operator auth, `/metrics`, per-person access policy, manifest TCP probes and HTTP probes (PHAROS-337, PHAROS-344, PHAROS-345).
- Require a bearer token checked against the store on every beacon report. Startup refuses any `PHAROS_BEACON_TOKEN_MODE` other than `local`, and a missing, wrong or unknown-host token answers 401 (PHAROS-338).
- Keep the store format and report schemas: a store written by `v261022144327.0.0` loads and round-trips unchanged and its tokens authenticate. Beacons stop writing settings a server sends (PHAROS-339).
- Read one versioned fleet data file (`contracts/fleet-data-v3.json`) from `PHAROS_FLEET_DATA_FILE`. A missing or invalid file never stops the server: it keeps the last good copy and the page and API show the problem and the data's age (PHAROS-346).
- Compute each host's status for a CVE. A kernel CVE compares fixed-in lines with the running and next-boot kernels; every other CVE takes its status from the file, labelled hand-declared with its last-verified time. Anything the code cannot show is unknown (PHAROS-340).
- Show reboot due for a staged kernel by reading the system profile when the beacon has the Nix mounts (PHAROS-341).
- Compute what each host is waiting for: a kernel reboot, commits behind the declared config and an old nixpkgs. Done is only ever a later report (PHAROS-342).
- Replace the appliance probes with credential-free host probes for hosts without a beacon, and keep each host's last answer across restarts. Ping runs under dropped capabilities (PHAROS-343).
- Add the Fleet, Updates, Handled, CVE and host pages behind login. Contact says how loudly a host's silence shows, by declared availability, separately from patch status (PHAROS-347).
- Refuse anyone off the login allow-list at the callback with a 403 and no session. Add one read-only operator token for `GET /hosts.json` and the new `GET /fleet.json`, and the `pharos` CLI commands `health`, `version`, `hosts`, `beacon`, `cves` and `updates` (PHAROS-344).
- Accept RUSTSEC-2026-0387 with its reason in `deny.toml`: `crypto-bigint` 0.5 is reached only through public-key ID-token signature verification (PHAROS-345).
- Declare `inspr-calver-3` from this release, with `release_sequence` continuing after the last CalVer2, `261022144327.0.0` at 27: `261031155226.0.0` at 28 was never published, and this release is 29. The version display moves to `inspr.calver-display.v3` from `inspr-at/inspr` `bd0a138`, vendored verbatim (PHAROS-345).

## 261022144327.0.0 - 2026-10-22

- Release image: Debian snapshot 20261022T120000Z and `libexpat1` pinned to 2.5.0-1+deb12u5 (CVE-2025-59375, CVE-2026-77214, both HIGH). The release scan refused the 261022140452.0.0 candidate on these; 261022140452.0.0 was never published.
- Distrust the compromised eMudhra/emSign chains (PHAROS-334, CVE sweep OPS-424): `webpki-roots` 1.0.10 drops emSign ECC Root CA - G3 like Mozilla and Debian; `rustls-webpki` 0.103.16 rejects paths through distrusted emSign intermediates (RUSTSEC-2026-0382); `rustls` 0.23.46 fixes RUSTSEC-2026-0346 to 0349; the runtime image moves to Debian snapshot 20261022T120000Z with `ca-certificates` 20250419~deb12u2.
- Add a config-selectable Aeon upstream for the Flow host (`inspr.pharos.flow-host-config.v2`): journey read with strict project node, project key and tenant verification, backwards-revision refusal, `/p/{project_key}?view=journey` navigation with an exact allow-list, and the classic Paimos path left untouched. No production change until the operator switches the config (PHAROS-313).
- Add an owner-only Aeon delivery adapter selected by `PHAROS_AEON_DELIVERY_CONFIG_FILE`. It reads Aeon stage handoffs, posts typed evidence, consumes one launch admission, and seals the result. The classic Paimos adapter is unchanged. pharosd refuses to start when both delivery configs are set (PHAROS-313).
- Add an ignored live roundtrip for that adapter. It runs only when `PHAROS_AEON_LIVE_ACK=disposable`, reads the bearer token through the production reader, and writes a value-free request report (PHAROS-313).
- Require an Aeon deploy intent's `delegated_launch.target_ref` to be that intent's artifact digest (PHAROS-313).
- Send only an Aeon-accepted blocker code on a stage result, and keep the Pharos reason token in the delivery journal (PHAROS-313).
- Close an Aeon handoff when its launch admission expires by journaling `admission_expired` and posting `policy_refused` while `now` is not strictly after `expires_at`. Aeon sets that expiry equal to the handoff and refuses a second admit, so there is no fresh attempt on the same handoff (PHAROS-313).
- Compare admission expiry at sub-second precision. A still-valid fraction of the expiry second stays open, and once that instant has passed the block stays local instead of replaying a result Aeon rejects as stale (PHAROS-313).
- Stamp failed or cancelled deployment evidence at the current time. A job that failed before the handoff existed would otherwise replay evidence Aeon rejects as predating the handoff (PHAROS-313).
- Link an Aeon retry to the previous review only when that job is review-retryable and still the host's latest update. A cancelled or succeeded predecessor starts a fresh review (PHAROS-313).
- Post the mapped Aeon blocker when crash recovery records a terminal launch block, including a consume abandoned after the operator cancels the job (PHAROS-313).
- Refuse an Aeon deploy intent that names an `update_restart_job_id` the delivery adapter does not own, at startup and before the job is bound (PHAROS-313).
- Require the live Aeon roundtrip to name the journey node key and to see every stage gate dark before it writes (PHAROS-313).
- Require the live Aeon roundtrip's candidate and deploy gates to be live before it writes. A dark gate cannot be admitted (PHAROS-313).
- Refuse an Aeon admit when the candidate or deploy gate is dark, and journal `stage_gate_not_approved` without confirming the host job. Aeon answers 403 `stage gate is not approved` (PHAROS-313).
- Classify an Aeon 403 as `stage_gate_not_approved` only when its error is exactly a stage-gate refusal. Any other 403 stays a credential failure. The live roundtrip checks the gates before the first evidence post (PHAROS-313).
- Check every Aeon response header for a reflected bearer token before copying a header into a trace, a panic, or the live report (PHAROS-313).
- Recheck the backup gate on every consume recovery, including while the posted readiness row is still inside the 600-second refresh window (PHAROS-313).
- Refuse to confirm a recovered Aeon launch when the fetched handoff already has a result or its admission does not match the journal. A newer attempt is not visible on that handoff (PHAROS-313).
- Withhold a reflected API key from Aeon delivery traces, panic text, and the live roundtrip report (PHAROS-313).
- Refuse the live Aeon roundtrip unless the journey project key, tenant, and handoff release match the disposable target named in the environment (PHAROS-313).
- Refuse to confirm a recovered Aeon launch when the handoff is no longer open or its authority no longer matches the journaled admission (PHAROS-313).
- Recheck the backup success gate before a consume replay refreshes launch readiness (PHAROS-313).
- Recheck that a recovered Aeon launch still belongs to the delivery adapter before confirming it (PHAROS-313).
- Post a failed Aeon result for a terminal launch block while the host job is still awaiting confirmation (PHAROS-313).
- Stop replaying unacknowledged Aeon evidence once the handoff is expired, closed, or already has a result, or once Aeon answers 409 `handoff is stale` or `handoff is terminal`. The row stays in the journal and is not posted again (PHAROS-313).
- Replay unacknowledged Aeon evidence before allocating the next sequence for a terminal launch block, so a failed deployment is not posted above a readiness row Aeon has not stored (PHAROS-313).
- Stop replaying verification evidence Aeon rejects as predating the handoff. A later beacon reuses that unstored sequence, and a closed window reports `reporter_stale` instead (PHAROS-313).
- Refuse to confirm an Aeon launch when the fetched handoff reports `authority_open` false or `superseded_by` is set, and journal that as `handoff_authority_not_open`, which maps to `policy_refused`, while the handoff is still inside `expires_at`. A handoff already past `expires_at` is journaled as `admission_expired` instead. When those fields are absent, confirmation still infers an open authority from the handoff state, an empty result, and the journaled admission (PHAROS-321).
- Remember the first handoff read from an Aeon origin that includes `authority_open`, and keep that fact in the delivery journal. A later handoff read that omits the field journals `authority_signal_missing` (`policy_refused`) and does not confirm the host job. An origin that never sends the field keeps the inferred check (PHAROS-321).
- Bind each Aeon delivery journal to one origin, and remember `authority_open` separately for every origin recorded in that journal. A journal with no origin record still starts and records the configured origin on the first handoff read. Startup refuses when the configured origin differs from an origin the journal already records; a new origin needs its own journal path. An origin that has sent `authority_open` still requires it after another origin is recorded, and a later omission journals `authority_signal_missing` (`policy_refused`) without confirming the host job (PHAROS-321).
- Select the live Aeon roundtrip's candidate and deploy gates by `gate_scope` (`journey.candidate` and `journey.deploy`). A dark or missing scope is named in the refusal. Stage keys are not that identity (PHAROS-321).
- Require the live Aeon journey to report `disposable: true` before any write. An operator marks the project with `aeon journey mark-disposable`. The operator-supplied project key, node key, project node, and release id remain required (PHAROS-321).
- Note that Aeon's handoff create response now matches GET (AEON-177). The delivery adapter still reads that handoff with GET (PHAROS-321).
- Pin Aeon-Contract major 1 for each reporter surface in `EXPECTED_CONTRACT_MAJORS`. The header check accepts any minor of that major. The handoff, evidence, launch and result body parsers stay strict, so an added field still fails the read, while `GET /api/me` is parsed loosely; this makes a version change diagnosable, and tolerant body parsing is tracked separately as PHAROS-324. When that parse fails and the observed minor for the surface is above `CONTRACT_MINOR_BASELINE`, the error names the surface, the observed version, and PHAROS-324. A different major, or a header that names another surface, is refused by name before the body is parsed. The refusal names the surface Pharos called and carries the validated major.minor or a fixed category, never the header text. The header is checked on the response, so a write already sent may have committed before the refusal. Pharos does not post a failure result for that refusal, and the refusal is not a rollback. The next handoff read acknowledges a stored result when that read is accepted and the result matches the journaled request. It does not copy an evidence, admit, or consume receipt. Evidence is sent again while the handoff is open, and that replay stops without a receipt when the handoff is closed, already has a result, or has expired. An admit is sent again. A consume the read shows as done is sent again, and the read supplies its receipt only when that post returns 409. Until an accepted response for a write that is still in flight, the journal can lag the handoff. The delivery journal records the last parsed major.minor per surface per origin. A contract-version fact does not bind the journal; the binding stays absent until the first handoff read. Once a surface has sent the header, including a header whose value could not be parsed, a later omission on a success, a stage-gate refusal, or an evidence replay stop is refused as a downgrade. An authentication failure or an upstream error without the header keeps its status. An origin that has never sent the header keeps the previous behaviour (PHAROS-322).

## 260925163010.0.0 - 2026-09-25

- Move the host report contract to `inspr.pharos.host-report.v7`, keeping v6, v5 and v4 as accepted predecessors. The backup validation record now retains the last successful selective restore (`last_success_at`) separately from the latest attempt and carries the restored-file count (`restored_files`); a later failed attempt no longer erases the success that drives the 30-day clock, a restore without at least one restored file is not observed as a success, the overdue alert follows that retained success, and older report versions refuse the new fields (PHAROS-304).

## 260922214617.0.0 - 2026-09-22

- Fleet cards, list and quick preview rebuilt on the approved Harbor design: fluid grid that fills the viewport (1 to 5 columns), fixed card regions with one attention line, a two-column protection panel, the moving heartbeat stage and a configuration footer; six-column list; 420px quick preview sheet with exact times and heartbeat history; phone and tablet layouts without horizontal scroll (PHAROS-310).

## 260922141211.0.0 - 2026-09-22

- Restore compact host cards and list rows with consistent typography, spacing and centered health marks, retaining the sidebar, header and lighthouse artwork (PHAROS-302).
- Show one moving heartbeat age indicator on each card and row; keep detailed history and policy in Quick preview. New reports reset the indicator, stale snapshots stop live motion, and reduced-motion preferences disable interpolation and arrival flashes (PHAROS-302).
- Populate preview health and backup evidence immediately from the rendered host, preserve it across refresh and host changes, and keep one clear link to the full workspace (PHAROS-302).
- Recover the refresh clock from document freeze and resume events. Physical Chrome window-focus recovery remains a separate live verification item (PHAROS-293).

## 260922101200.0.0 - 2026-09-22

- Keep the hosting server’s list cells neutral like every other host while preserving its lighthouse identity marker; cover every card and cell border on desktop and mobile (PHAROS-302).
- Publish a guarded family UI runner for real OIDC sign-in and private desktop/mobile-size evidence across Aithema, Paimos, Pharos and Janus; record observed MFA and require each app's approved restricted scope (PHAROS-308).

## 260921221314.0.0 - 2026-09-21

- Preserve the existing shell, seven navigation entries, and lighthouse artwork. Aggregate host health reasons on a compact list, open the native host workspace from the host name, and keep Quick preview separate (PHAROS-290, PHAROS-296, PHAROS-300).
- Keep heartbeat history on a stable time axis separate from the current arrival indicator, and continue the clock and refresh while a visible window is unfocused (PHAROS-291, PHAROS-293, PHAROS-297).
- Default fleet heartbeat grace to 15 seconds after cadence. Omit a host override to inherit, accept zero as an override, and clear it with Use fleet default. Stale and down cutoffs stay authoritative (PHAROS-292).
- Keep daily backup and selective restore independent. A restore of at least one file becomes overdue only strictly after 30 days, and unknown evidence stays unknown. A disabled backup is not an exemption (PHAROS-294).
- Use "No pending changes" for idle lifecycle work, which is not a package-freshness claim. A deployable update is a proven nixcfg commit gap; a channel-tip difference alone is not one (PHAROS-306).
- Add a guarded personal headless inspection that performs no application mutations. An enrollment prompt is recognized and not submitted (PHAROS-303).
- Upgrade every reader of the shared host-preferences registry before publishing a populated host override (PHAROS-292).

## 260921161439.0.0 - 2026-09-21

- Gate nixpkgs-difference attention on the age of the deployed revision using the server clock. The fleet default is 30 days, editable in Settings; a host may override it through its alert preferences. A revision must be strictly older than the effective threshold; equal or unknown ages stay quiet (PHAROS-289).
- Persist fleet freshness settings atomically and keep server-rendered and refreshed cards consistent. Proven update and deployment proposal eligibility are unchanged (PHAROS-289).
- Rollout: upgrade pharosd and every beacon that reads the shared host-preferences registry before publishing a per-host age override. The nixcfg host-settings workflow and contract must support the optional field before overrides are used (PHAROS-289).

## 260921083754.0.0 - 2026-09-21

- Read the release-history scheme label from the verified INSPR presentation bundle, displaying `INSPR-VER2` while retaining the machine scheme id; reject unknown schemes during the build (PHAROS-284).

- Show release-history ages in muted, right-aligned text with readable day, week, month and half-year units; retain exact dates on hover for calendar and legacy versions, omit the Unreleased section, and align release metadata with a subtle release-details download button (PHAROS-283).

## 260920201529.0.0 - 2026-09-20

- Replace credential-requiring CARTO tiles with an optional key-free OpenFreeMap basemap. Load external map resources only after contextual permission while preserving fleet labels and controls when offline (PHAROS-280).
- Keep browser assets self-hosted, remove legacy fleet preference cookies, bound explicitly selected preferences to 180 days, and document/test storage and external-resource behavior (PHAROS-273).
- Enforce HTTPS for OIDC provider requests and verify scoped private-CA trust with real HTTPS acceptance, rejection and login-flow tests (PHAROS-272).
- Fix enabled external NixOS beacon consumers by reading metadata from the original source; cover isolated default/exported consumers, filtered-source absence and native Darwin tests in CI (PHAROS-276, PHAROS-278, PHAROS-279).
- Prevent delayed scroll events from closing a newly opened mobile host-action menu (PHAROS-278).
- Update the vendored doctrine to v0.13.0 and retain the verified calendar presentation bundle (PHAROS-274).

## 260915083121.0.0 - 2026-09-15

- Update rustls to 0.23.45 to reject TLS handshake messages crossing encryption levels (RUSTSEC-2026-0285).

- Preserve existing root machine endpoints when the browser uses a native public prefix, with identical report and agent authentication. Keep browser/account routes prefix-only and redirect the exact trailing browser root without rewriting callbacks (PHAROS-258).

## 260914004518.0.0 - 2026-09-14

- Coalesce superseded Paimos owner handoffs only when they bind the same failed predecessor job and identical durable lineage, while retaining ambiguity, ownership, confirmation and retry-linkage refusals (PHAROS-206).

## 260913221718.0.0 - 2026-09-13

- Let a fresh Paimos owner execution create one durable, deterministic review retry after an adapter-owned pre-confirmation failure, preserving the failed attempt and all normal review, confirmation and fleet gates while refusing foreign, ambiguous, changed-lineage or post-confirmation failures (PHAROS-206).
- Adopt the approved INSPR Calendar Version display bundle from source `83d26aa605b21493d22805ba477e6ac279b6409d`: render Pharos release coordinates with the shared Pretty presentation and interaction, current product color, canonical keyboard/click copy and reduced-motion behavior. The complete local module and license closure is pinned and verified offline before every build; canonical version grammar, declared scheme and immutable release identities are unchanged (PHAROS-271, INSPR-424).
- Support an optional owner-selected PEM CA bundle for OIDC discovery and token requests with bounded certificate-only parsing, safe file-custody checks, redirect refusal, and trust scoped to the OIDC client; bundled WebPKI roots remain the default (PHAROS-272).

## 260913150822.0.0 - 2026-09-13

- Add owner-declared, bounded HTTP service health probes with exact manifest bindings, explicit status and optional marker checks, independent cadence and timeout policy, and coarse access-filtered status projection (PHAROS-266).

## 260912102405.0.0 - 2026-09-12

- Explicitly install the PCRE2 security update from the existing immutable Debian snapshot; retain the base image and libssh2 fix (PHAROS-269).
- Read Docker 29 descriptor maps through filtered JSON while preserving legacy image identity support and strict digest classification (PHAROS-268).
- Retain sequence 12 as a refused release candidate: its image scan found the PCRE2 issues fixed in this successor; its tag and coordinate remain unchanged.

## 260912093525.0.0 - 2026-09-12

- Resolve Docker 29 engine manifest and index identities to measured OCI configuration digests through the local descriptor chain (PHAROS-268).
- Cache validated immutable image identities to avoid repeated exports during beacon collection, preserve legacy configuration IDs, and reject ambiguous or tampered image evidence.

## 260911173640.0.0 - 2026-09-11

- Add an explicit, default-off delegated delivery mode that consumes a one-use Paimos launch admission rooted in human review and confirms only the existing ready Pharos job (PHAROS-206).
- Persist candidate and consumption receipts across retries, revalidate target and reviewed-plan bindings, and retain attended operation when delegated delivery is not configured.
- Pin the launch-admission schema and fixtures byte-exact to Paimos's protected release merge `b3e4634af72fa2d1fec51b3d8ca8b7ced2e95270` and published `v260911172741.0.0` OCI index `sha256:3143fe79fb72ba1f1ef8fef4380e2ca5285ee011058d6f4f3e9e3da10e9d2155`, and cover admission, replay, refusal and recovery with real network tests. This supply-chain admission is not a claim of runtime deployment.
- Add an optional protected PEM CA file for the Paimos HTTPS adapter only. Bundled roots remain the default; exact-origin confinement, redirect refusal, and certificate chain, hostname and validity-time verification remain enforced (PHAROS-267).

## 260911012118.0.0 - 2026-09-11

- Update the embedded INSPR Flow shell to the immutable 0.1.5 release, including its responsive host layout and project navigation fixes. Verify the vendored files against the pinned upstream source, archive digest and notices. Existing scoped navigation and deployment authority remain unchanged (PHAROS-257).

## 260910215149.0.0 - 2026-09-10

- Adopt the final shared calendar display revision 3 from inspr-modules 0.10.0: use the approved segment weights and sun tint for the date, while preserving canonical version text and plain legacy rendering. Verify the bundled display data against its immutable upstream bytes, including builds without the doctrine checkout (PHAROS-264).

## 260910065821.0.0 - 2026-09-10

- Render calendar v2 versions in the sidebar pill and the release sheet with the doctrine display weights: per-segment opacity and the deep-accent tint on the date, read at build time from `contracts/inspr-calendar-version-display/calendar-version-display.json`, an in-repo copy pinned byte-for-byte to `doctrine/lib/calendar-version-display.json` (inspr-modules 0.9.0) by `scripts/check-calendar-version-display.sh`. The element's text content and `data-version` stay the canonical label; v1 and legacy versions render plain (PHAROS-261, INSPR-400).

## 260909202506.0.0 - 2026-09-09

- Coordinate `260909194540.0.0` (sequence 6) was reserved first; its publication was refused by the release gate before any artifact existed, so it stays a tag-only reservation and sequence 7 carries the release.

- Adopt INSPR Calendar Version v2 (PHAROS-259, INSPR-395): releases are now the UTC reservation second as `YYMMDDhhmmss.0.0`, a fixed-width, string-sortable and SemVer-syntactic coordinate with no numeric aliases. The migration anchor records legacy → calendar v1 (26.09.01.13.29.31 … 26.09.08.23.58.28, sequences 1–5) → calendar v2 from sequence 6; the Cargo mapping becomes the identity. Every published tag, image and changelog entry stays exactly as it is.
- Accept `inspr-calendar-v2` next to `legacy` and `inspr-calendar-v1` in deployed-artifact evidence, approved release envelopes, Paimos delivery intents, the CLI version view and the release dialog, validating each version only against the grammar of its declared scheme. Unknown schemes still fail closed.
- Adopt the republished Paimos external-stage v2 contract (schema, owner fixture with the calendar v2 deployment and verification pair, re-certified manifest) so Paimos delivery handoffs can carry v2 identities.

## 26.09.08.23.58.28 - 2026-09-08

- Support an optional native public URL prefix for Pharos pages, forms, assets, API responses, login callbacks and Flow navigation while keeping standalone root hosting unchanged (PHAROS-258).
- Build application URLs explicitly so shared-origin hosting preserves peer application links and existing authentication and cookie protections.

## 26.09.08.11.36.59 - 2026-09-08

- Add opt-in shared Flow navigation to fleet and host workspaces, with host-verified identity and scoped Paimos projection. Review and Start route back to Paimos for fresh authorization; they never deploy from the Flow footer (PHAROS-257).
- Keep fleet content and add-server controls usable when Flow is unavailable, and restore the shell automatically on full ten-minute boundaries, including recovery from an initial outage.
- Exercise the shipped bootstrap with mock OIDC and Paimos browser tests, including denied or stale identity, guarded navigation and outage recovery. Existing Pharos deployment and verification handoffs remain unchanged.

## 26.09.07.22.08.13 - 2026-09-07

- Refresh the immutable Debian bookworm-security snapshot so published images include the fixed `libssh2-1` package for CVE-2026-58050 and CVE-2026-7598; keep git, SSH, and restic runtime features, and keep the release vulnerability, SBOM, provenance, and signature gates fail-closed (PHAROS-206).

## 26.09.07.20.52.53 - 2026-09-07

- Add guarded Paimos deployment and verification handoffs with durable, idempotent job ownership. Operator confirmation remains required before host actions.
- Bind success to later measured container artifacts and preserve host-report v4/v5 compatibility alongside v6 evidence.
- Keep Janus dependency evidence distinct from Pharos ownership. Roll out the control plane before v6 beacons; configure artifact observation explicitly.

## 26.09.01.13.29.31 - 2026-09-01

- Adopt INSPR Calendar Version v1 with an explicit legacy migration anchor,
  stable-channel sequence and reversible Cargo ecosystem mapping (PHAROS-255).
- Make release publication tag-only and recoverable, validate an untagged
  digest-only candidate before final OCI admission, and sign an exact
  release-set with supply-chain evidence plus the v0.2.0 rollback authority
  before moving the mutable `latest` alias (PHAROS-255).
- Add version scheme, channel, sequence and ecosystem metadata to `/version`
  while preserving the canonical calendar coordinate in the UI and CLI
  (PHAROS-255).

## 0.2.0 - 2026-09-01

- Replace generic workflow buttons with state-specific, consequence-aware next
  actions so settings, updates, restarts, removals, onboarding, and recovery
  always tell the operator what one safe click will do next (PHAROS-250).
- Publish host-scoped terminal workflow receipts with truthful requested,
  declared, executed, and verified evidence; make every receipt reachable from
  its exact Activity row and recover safely from stale or unauthorized links
  (PHAROS-251).
- Classify beacon report rejection as actionable terminal or retryable failure,
  keep diagnostics value-free, and surface the safe recovery boundary instead
  of leaving a host silently retrying an impossible request (PHAROS-253).
- Move host settings into the durable host workspace, preserve quick edits as
  an explicit local draft, route every saved workflow to its real handler, and
  retire the stale top-level settings path without creating a dead end
  (PHAROS-254).

## 0.1.98 - 2026-09-01

- Open a context-preserving host drawer directly from Fleet, summarize the
  host's current posture and next step, keep quick-setting edits as an
  explicitly unsent local draft, and hand that draft to the guarded host
  settings review with one clear action (PHAROS-247).
- Show truthful start, last-evidence, next-check, rounded expected-range,
  overdue, and escalation facts on every saved host workflow; keep recovery
  bound to the exact effect and same-run idempotency key, resume automatic
  reconciliation after restart, and stop polling terminal or withdrawn runs
  without discarding their receipt (PHAROS-249).
- Give read-only users one consistent access-request path across Fleet, host
  settings, provider connections and managed services; name the required Fleet
  manager role and Pharos administrator owner while enforcing the same manager
  boundary at settings, provisioning, and managed-service mutation endpoints
  (PHAROS-248).

## 0.1.97 - 2026-09-01

- Refresh the immutable Debian bookworm runtime base and snapshot so published images include the fixed `libexpat1` package for CVE-2026-56408; keep the release vulnerability, SBOM, provenance, and signature gates fail-closed (PHAROS-252).

## 0.1.96 - 2026-09-01

- Add a durable per-host workspace with a state-aware settings task rail, stable deep links, and responsive desktop/mobile layout so the operator always has one visible safe next step (PHAROS-244).
- Persist value-free next-action ownership, timing, idempotency, recovery, and terminal receipts across settings and removal handoffs; automatically reconcile exact host evidence without refresh-as-progress, survive restarts and uncertain responses, and serialize withdrawal/replacement races against exact-run completion (PHAROS-245).
- Replace managed-service dead ends with executable setup, retry, recovery, and owner-review actions; failed removals reuse the same reviewed generation safely, respect recovery deadlines and active leases, and never expose or recreate secret values (PHAROS-246).

## 0.1.95 - 2026-08-31

- Turn an accepted settings request whose exact nixcfg declaration is loaded into a one-click `Apply on <host>` path: atomically link one idempotent guarded deployment, preserve the settings request as the visible parent across review, confirmation, retry, recovery, and reload, keep backup, Janus, fleet-lock, rollback, and attended-confirmation gates intact, block withdrawal once guarded work exists, and complete only when the host reports the exact requested values (PHAROS-241).

## 0.1.94 - 2026-08-31

- Recover older accepted settings runs that have retained exact pending values but no durable nixcfg receipt: show the missing handoff honestly across Fleet and Agora, pause background polling until the operator chooses one guarded `Continue request`, persist the recovered payload before dispatch, prevent duplicate sends, fail uncertain outcomes closed, skip redispatch when the reviewed declaration already matches, and offer a clear fresh-start path when the values are unavailable (PHAROS-240).

## 0.1.93 - 2026-08-31

- Reconcile saved settings workflows with the currently loaded reviewed nixcfg declaration, retain the exact repository request correlation for new handoffs, keep declaration separate from host execution, and tell operators when deployment or beacon recreation is the remaining step; matching beacon evidence remains the only success path (PHAROS-239).

## 0.1.92 - 2026-08-31

- Keep the Fleet host-actions control visibly chromed at rest in grid and list views, badge it when lifecycle work needs attention, and hide healthy backup chips while leaving non-healthy backup posture visible; live refreshes preserve those visibility rules and move focus safely when a healthy chip disappears (PHAROS-221).
- Make the Fleet freshness rail exception-first: keep quiet revision evidence in technical details, show only unverified, end-of-life, drift, backup, and reboot faults in one horizontally scrollable row, preserve severity and focus across live refreshes, and provide overflow controls plus accessible pointer and keyboard popovers (PHAROS-222).
- Keep the desktop lifecycle-ladder connector behind its labels without changing the narrow-screen vertical rail, with browser coverage for both desktop and mobile viewport geometry (PHAROS-236).
- Make accepted settings handoffs name the outstanding nixcfg review, merge, deployment, and matching host evidence; offer an idempotent `Check host now` read of the same durable workflow, keep manual checks on one poll loop, restore the wait after reload, and complete only from the matching host report (PHAROS-237).

## 0.1.91 - 2026-08-28

- Turn Ready to apply into a guarded `apply_declared` host workflow with the same fresh-backup and confirmation gates as an update, skip restart only when the reviewed plan says it is unnecessary, preserve the deployed v1 target-agent lease, and show the fleet-lock owner before an operator can issue a request that would be rejected (PHAROS-216).
- Populate bounded service observations from local Compose discovery: aggregate replicas without exposing raw Docker data, leave services without healthchecks unknown, distinguish probe failure from service failure, cache on a separate cadence, and report overflow explicitly (PHAROS-188).
- Detect de-converged appliance-tier hosts with fixed, debounced ICMP and SSH probes while keeping powered-off workstations quiet; optionally read one size-bounded convergence marker through the existing pinned SSH boundary, without installing an agent, storing a credential, or attempting remediation (PHAROS-180).
- Fail closed on beacon container health when the report marker cannot be replaced: `pharos-beacon healthcheck` proves the beacon's atomic temp+rename write is possible (directory writable and the existing marker replaceable despite immutable flags, ACLs or sticky ownership, probed through a hard link so the marker is never touched, with fixed-name artifacts that every run recovers) before trusting a recent marker, names the path and reason otherwise, never follows a symlink at the marker path, a failed startup reset only unlinks the previous marker, never writing into it, writes and probes share a marker lock so a blocked write temporary is detected instead of raced, the startup reset runs in one lock scope and unlinks only the marker it observed, and the marker names the beacon process that wrote it (with the canonical kernel boot id on Linux) so state from a previous run never becomes healthy again merely because its obstacle clears (PHAROS-203, PHAROS-230).
- Move every pinned GitHub Action off Node 20 to reviewed Node 24 or non-JavaScript releases, and enforce the exact immutable action/runtime inventory with a mutation-tested, fail-closed CI check (PHAROS-177).
- QA only: adopt the orphaned history-dot hover/focus regression into the synthetic browser harness and document that Cargo `target/` is disposable build cache, not a home for tests or captured infrastructure fixtures; runtime behavior is unchanged (PHAROS-205).

## 0.1.90 - 2026-08-28

- Make container health diagnosable and truthful for both image roles: `pharosd healthcheck` refuses to guess the bind address when `PHAROS_ADDR` is unset and reports the failing target or HTTP status, `pharos-beacon healthcheck` states why the beacon is unhealthy (one-shot mode, missing or invalid report state, no successful report yet, clock skew, stale age against the interval), and `PHAROS_BEACON_HEALTH_FILE` relocates the beacon's report state; deployments can drop `--no-healthcheck` workarounds (PHAROS-203).

## 0.1.89 - 2026-08-27

- Keep host setting edits local until an explicit review and confirmation creates exactly one saved SettingsChange request, with clean draft discard and clear requested consequences (PHAROS-225).
- Follow a confirmed SettingsChange live through recorded host evidence, advancing the truth ladder only from matching reports and stopping polling once the workflow is terminal (PHAROS-226).
- Make the shared container healthcheck role-aware: `pharosd` keeps its readiness probe while `pharos-beacon` becomes healthy after a successful report and unhealthy when reporting goes stale (PHAROS-204).

## 0.1.88 - 2026-08-27

- Show one truthful lifecycle control for each host, backed by a server-computed priority projection that keeps simultaneous and recovered workflows visible (PHAROS-214, PHAROS-219).
- Anchor the Fleet host Actions menu to the invoking card across desktop and mobile refreshes (PHAROS-220).
- Terminalize successful system-update proposals, deduplicate dispatch, and make uncertain guarded handoffs explicitly recoverable (PHAROS-217).
- Add a fact-based Observed / Declared / Requested / Executed / Verified ladder, explicit next-action consequences, and SettingsChange withdrawal that preserves any open nixcfg proposal (PHAROS-215).

## 0.1.87 - 2026-08-24

- Fleet freshness chip row clips inside the card and fades at the right edge (PHAROS-211).

## 0.1.86 - 2026-08-23

- Fleet host cards show deployed / nixcfg / nixpkgs as three one-line chips that share the card width, with a right-edge fade (PHAROS-211).

## 0.1.85 - 2026-08-23

- Fleet grid host cards no longer overlap (clip heartbeat stage, contain card layout, align grid items to start). PHAROS-211.

## 0.1.84 - 2026-08-22

- Bind Paimos crash replay to the exact current owner intent and canonical origin, rejecting configuration drift before any network access while preserving credential rotation.
- Keep cleartext loopback transport test-only and require exactly one canonical response media type, no content encoding, and exact HTTP status-to-duplicate receipt semantics.
- Disable every reqwest transparent response decoder, retain identity-only negotiation, and prove gzip, Brotli, zstd, and deflate refusal over the real client path with feature-unified CI.

## 0.1.83 - 2026-08-22

- Add the opt-in, reporter-only Paimos external-stage adapter pinned to schema major 1, Paimos v5.11.0, certified commit `e5f4c86bc061775c853d5847e8fb8bb7e3a31c34`, and the exact released owner/dependency fixture bytes.
- Require separate owner-only API-key and per-handoff credential files, journal exact requests before sending, and replay with idempotency derived only from handoff, sequence, and request digest.
- Report deployment only from an existing completed guarded `UpdateRestart` plus matching later Nix-generation evidence, and report verification only from a separate handoff after a still-later fresh beacon for the identical locally configured artifact and environment.
- Bind ambiguous crash replay to the exact current owner intent, keep cleartext loopback transport test-only, and require singleton JSON media, no content encoding, and exact duplicate/status semantics.

## 0.1.82 - 2026-08-20

- Independent machine-operator credential verifier using SHA-256 bearer tokens instead of OIDC. Invalid or unavailable bearer credentials fail closed (401/503) without falling back to cookie authentication or open mode.
- Typed `HostNeedIntent` resource via `POST /host-need-intents` creates Hetzner paid-plan review records (`apply: false`). No PPM webhook integration.
- Capability-named Janus projection roots for `pharos-beacon-token` and `pharos-machine-operator` credentials, both using hash-dir v2 format (`generation-{id}.json`).
- Read-only `pharos` CLI gated by `PHAROS_OPERATOR_TOKEN_FILE` environment variable. No agent endpoints (`/agent/*`).

## 0.1.81 - 2026-08-10

- Resolve the official NixOS channel tip from its bounded HTTPS `git-revision` publication instead of downloading GitHub's complete nixpkgs ref advertisement, eliminating host-speed-dependent comparison timeouts.
- Accept only a size-bounded exact lowercase Git object ID over HTTPS and allow only the official channel-to-release redirect; every network, redirect, size, or parse failure remains explicitly unknown.
- Keep exact fail-closed Git comparison for explicitly configured custom nixpkgs remotes and expose an optional channel-publication base for controlled deployments.

## 0.1.80 - 2026-08-10

- Tie Nix freshness to strict active-generation evidence containing the exact nixcfg revision, flake.lock SHA-256, and resolved nixpkgs revision instead of trusting a mutable checkout.
- Compare the deployed revision with a freshly fetched authoritative branch in an isolated writable reference repository, distinguishing current, behind, ahead, diverged, and unknown; a failed fetch never reuses a stale tracking ref.
- Compare the locked nixpkgs revision with the exact current tip of its declared channel. Lock age remains context, while only exact revision equality can claim current.
- Move the host report contract to `inspr.pharos.host-report.v5`, keeping v4 as the accepted predecessor; predecessor or incomplete evidence renders unverified rather than up to date.

## 0.1.79 - 2026-08-10

- Report the stalest other root nixpkgs-family input by name, age, and channel as neutral lock-maintenance context while keeping transitive inputs excluded and the system nixpkgs as the sole source of host patch posture.
- Move the host report contract to `inspr.pharos.host-report.v4`, keeping v3 as the accepted predecessor for the control-plane-first rollout and rejecting v2.

## 0.1.78 - 2026-08-10

- Load local registration and beacon credentials from read-only runtime files with `_FILE` precedence, remove exactly one trailing line ending, and fail startup on a missing, invalid or empty file instead of falling back to an environment value.
- Move the self-host and NixOS integration paths to file-backed registration so credential values no longer need to enter the service environment.

## 0.1.77 - 2026-08-08

- Request the nixcfg retirement proposal whenever a removal must retire a credential, not only when it must remove a declaration, so removing a Janus-managed host that nixcfg does not declare no longer revokes reporting and then strands with the credential live.
- Fail such a removal closed when the proposal cannot be requested, and stop offering it in Fleet, instead of starting a removal that can never complete.
- Report a stuck credential retirement as a missing declared retirement intent rather than an invalid contract, since retrying cannot change it.

## 0.1.76 - 2026-08-08

- Report the age and channel of the nixpkgs a host is actually built from, rather than the oldest input whose name resembles nixpkgs, so an unreferenced or transitive stale input no longer reads as a patching gap on an otherwise current host.

## 0.1.75 - 2026-08-08

- Report the age of the oldest nixpkgs input and the release channel it tracks, so a frozen nixpkgs no longer reads as fresh because some other flake input moved recently.
- Flag an end-of-life NixOS release channel as a distinct signal that outranks any age number, classified by the control plane so a newly expired release needs no fleet-wide beacon roll.
- Move the host report contract to `inspr.pharos.host-report.v3`, keeping v2 as the accepted predecessor; deploy the control plane before rolling beacons.

## 0.1.74 - 2026-08-08

- Announce a completed host-removal reconciliation once instead of on every reconciliation pass, so a durable retirement record no longer emits a steady operational log line after its removal has finished.

## 0.1.73 - 2026-08-08

- Allow removal of a Janus-managed host that has no declared manifest, which previously dead-ended on a conflict because declarative cleanup and credential retirement were treated as one stage.
- Keep a retired host durably visible until every applicable removal stage completes, so an outstanding credential retirement can no longer be hidden behind an apparently finished removal.
- Name declarative cleanup and credential retirement separately in the removal dialog before confirmation, replacing the registration-only scope previously shown for undeclared managed hosts.

## 0.1.72 - 2026-08-04

- Replace dead-end OIDC callback failures with a branded, accessible one-action recovery flow that clears obsolete browser state and preserves only validated local return destinations.
- Handle expired, replayed, wrong-browser, concurrent-tab, and post-restart login state deterministically without redirect loops or replaying non-idempotent requests.
- Classify token exchange failures into value-free transport, provider, malformed-response, and verification categories with appropriate `503`, `502`, and `401` responses.

## 0.1.71 - 2026-08-04

- Complete logout with a POST-redirect-GET response so browsers reach the GET-only signed-out page without replaying the logout form, while preserving CSRF validation, session removal, and cookie expiry.

## 0.1.70 - 2026-08-04

- Polish Fleet host-card lifecycle states with consistent “Change requested”, “Ready to apply”, “Restart required”, and quiet “Up to date” indicators.
- Align each lifecycle indicator to the combined width of the two fixed Nix freshness cells and their gap, remove duplicate freshness attention, and place the host actions menu before backup status.

## 0.1.69 - 2026-08-04

- Route per-backup Stale and Failed posture transitions through the durable alert incident/outbox pipeline, including preference suppression, stable deduplication, escalation, Telegram delivery, recovery, and in-place migration of existing host-down alert state.

## 0.1.68 - 2026-08-04

- Polish Fleet host cards by moving settings into the actions menu, reducing backup posture to a color-aware ghost control, and compacting freshness, timestamps, availability, and heartbeat-window controls without changing list view.
- Add accessible hover, focus, and reduced-motion behavior for icon-backed flake.lock age and commits-behind facts while preserving their structure during live refreshes.

## 0.1.67 - 2026-07-30

- Give the opaque, signed managed-service setup intent a bounded fifteen-minute outer window so page review and one complete five-minute Janus passkey step-up no longer share the same deadline; exact target/user binding, cancellation, expiry, and single-use consumption remain unchanged.

## 0.1.66 - 2026-07-29

- Align the managed NixOS bootstrap lease with the reviewed executor's two-hour hard runtime so a legitimate long-running install does not become an ambiguous recovery solely because its one-hour lease elapsed.

## 0.1.65 - 2026-07-29

- Reconcile an ambiguous Hetzner server deletion with bounded read-only inventory checks after exactly one destructive request, without automatically replaying the provider operation.
- Recover a lost cleanup response from durable job state and refresh Fleet automatically once terminal removal is confirmed, including delayed identity retirement.

## 0.1.64 - 2026-07-27

- Let an authenticated operator request fresh exact-generation health evidence when delivery and reload completed but verification ended in a safe failure.
- Reopen only the existing operation's verification phase: require the current declaration, reject newer work or incomplete delivery, and never create, rotate, transport, or reveal another secret.
- Replace the misleading fresh-setup action with a focused “Recheck recovered service” path, preserving strict value-free responses, durable idempotency, and host-scoped verification leases.

## 0.1.63 - 2026-07-25

- Let a safely failed or rolled-back first managed-secret setup start a fresh passkey-confirmed attempt instead of leaving the operator on a disabled dead-end control.
- Explain that the failed value was never activated, keep technical evidence optional, and preserve the no-reveal/value-free browser boundary.
- Point source, CI, package, and Nix metadata at the transferred `inspr-at/pharos` repository.

## 0.1.62 - 2026-07-24

- Add the managed-service secret CRUD control plane: declaration-locked service and slot selection, signed single-use Janus handoffs, value-free operation leases, exact host execution, health-confirmed activation, replacement rollback, and recoverable removal quarantine.
- Ship a focused, accessible Services UX that offers generated or one-time imported values without reveal, copy, or secret-shaped evidence; keep future consumer types subtle and managed services first.
- Add closed release assurance for the cross-repository Pharos, Janus, and host-agent contract, including real desktop/mobile Chromium coverage and fail-closed adversarial paths.

## 0.1.61 - 2026-07-23

- Reconcile an uncertain managed bootstrap through an explicit read-only lease that proves the exact job credential and installation artifacts are absent before allowing the existing server to retry.
- Keep uncertain, failed, expired, and ambiguous evidence fail-closed; prevent cleanup while reconciliation is active; and guide operators through the safe recovery state without replaying installation work.

## 0.1.60 - 2026-07-23

- Honor the kebab-case managed provisioning state contract in the setup assistant, expose SSH host-key attestation and accurate installation guidance, keep identity-retirement polling active, and fail closed on unknown states.
- Load deterministic value-free managed-service secret-slot declarations from nixcfg, reject malformed, ambiguous, cross-host, or stale declarations for mutation, and expose declaration/load status separately from Janus-owned delivery and observed health.
- Issue short-lived Ed25519-signed managed-service setup intents, keep browser handoffs opaque, authenticate Janus retrieval, bind cancellation to the initiating OIDC principal, and durably close delivery/cancellation races.
- Add a focused Services view for declared managed-service secret slots, with locked targets, one value-free setup action, plain lifecycle/progress language, safe offline and declaration-error recovery, and a Janus handoff that never asks Pharos for a source or value.

## 0.1.59 - 2026-07-23

- Reconcile current Hetzner server responses through their top-level location while retaining the legacy nested datacenter fallback, sharing one exact fact matcher across creation and uncertain-result recovery, and rejecting missing or conflicting location evidence without replaying paid work.

## 0.1.58 - 2026-07-22

- Carry a reviewed Hetzner paid plan through durable creation, SSH host-key attestation, a leased NixOS bootstrap, and the first authenticated heartbeat without automatically replaying uncertain work.
- Bind every job to one managed executor and Janus credential reference, and require exact ownership plus credential retirement for destructive recovery.
- Continue the in-app server assistant through verification and installation while keeping provider execution and executor readiness behind independent activation gates.

## 0.1.57 - 2026-07-22

- Keep the immediately preceding host-report contract valid during a control-plane-first rolling upgrade, reject mismatched or older schema/version pairs, and enforce that bounded compatibility window in the release contract tests.

## 0.1.56 - 2026-07-21

- Pin the release signer to cosign v2.5.2, the version checksum-bootstrapped by the reviewed installer action, instead of requesting an incompatible v3 release whose assets use a different verification format.

## 0.1.55 - 2026-07-21

- Keep BuildKit's signed OCI provenance and SBOM attestations for private-repository releases, verify both before signing, and verify the keyless image signature before admitting the release.
- Remove the unsupported duplicate GitHub attestation API call, which rejects user-owned private repositories after the image has already passed its build, vulnerability scan, and SBOM gates.

## 0.1.54 - 2026-07-21

- Make report, alert, provider, and workflow persistence crash-safe and fail closed with bounded reads, checksummed durable sidecars, serialized mutation, startup validation, and explicit delivery supervision.
- Split startup, routing, alerting, provisioning, Janus authentication, and UI rendering into reviewable modules, and move the static interface into separately testable assets without changing route authorization boundaries.
- Consume Janus beacon verifier generations as immutable snapshots, reject invalid pointers, schemas, digests, permissions, and partial updates, and enforce producer/consumer compatibility against one byte-identical fixture in CI.
- Add a signed in-process OIDC authorization-code/PKCE end-to-end test, strict browser security-header coverage, report-contract property tests, and real-browser accessibility, focus, responsive, alignment, and visual-regression checks.
- Pin the Rust and Node toolchains, GitHub Actions, container bases, dependency workaround, and outbound provider behavior; publish vulnerability-scanned images with SPDX SBOM, provenance, and keyless signatures.
- Enforce warning-free Rust, dependency policy, shell lint/format, 80% line coverage, Nix package builds, hardened self-host container posture, and Linux arm64 image smoke coverage in the release path.

## 0.1.53 - 2026-07-21

- Make Fleet foreground recovery atomic: stop client-side heartbeat projection, supersede stale requests, apply one authoritative host snapshot, and only then restart the clock.
- Stop trusting suspended background timers, expose a clear synchronizing or out-of-date state, and preserve last-known host states when synchronization fails.
- Reconcile Fleet counters, cards, rows, timestamps, and heartbeat history from the same snapshot, with executable lifecycle regressions for suspension, rapid refocus, request replacement, and failure handling.

## 0.1.52 - 2026-07-21

- Format provider-plan monthly prices with the browser locale, the catalog currency symbol, and exactly two decimal places.
- Present a completed connection awaiting installation activation as an amber attention gate instead of a red provider failure, while keeping paid execution disabled.

## 0.1.51 - 2026-07-21

- Treat a verified provider connection as complete independently from the installation's paid-execution switch, while keeping managed creation locked until explicitly enabled.
- Hand the completed provider guide to the server assistant and explain the remaining installation-level activation gate instead of looping back to another connection test.
- Keep incomplete provider help expanded, automatically collapse it after every setup check is green, and preserve manual expand/collapse access.
- Vertically center every numbered provider-assistant circle with one shared system-font and line-height rule.

## 0.1.50 - 2026-07-21

- Preserve valid human-readable Hetzner SSH-key and firewall names, including names containing characters such as `@`, when building provider dropdowns.
- Explain that the SSH-key dropdown is sourced from public-key names returned by the current Hetzner project and never reads or uploads private key material.
- Keep numbered setup tasks on one grid-aligned column and describe changing public addresses generically as dynamic IPs.

## 0.1.49 - 2026-07-20

- Make the Hetzner firewall assistant branch explicitly between a static bootstrap executor, a dynamic-IP connection, and a Tailscale end state before showing firewall-creation steps.
- Treat a dynamic `/32` as temporary attended access that must be refreshed immediately before later paid creation and bootstrap, while keeping SSH keys mandatory under CGNAT.
- Prevent Tailscale `100.x` addresses from being presented as public Hetzner sources, document the current public-SSH bootstrap boundary, and require verified tailnet access before removing public SSH.

## 0.1.48 - 2026-07-20

- Turn the Hetzner firewall assistant into a literal English/German walkthrough of the current form, including how to remove the default Any IPv4, Any IPv6, and optional ICMP entries.
- Explain TCP, SSH port 22, and the single-address `/32` boundary in beginner language, with an exact ready check before firewall creation.
- Keep the macOS source range in the local clipboard with Fish-safe execution and explicitly prevent operators from sharing the real address in chat, tickets, or logs.

## 0.1.47 - 2026-07-20

- Add an English/German Hetzner portal-label switch with localized official documentation links and safe project-selector links for every provider setup destination.
- Run every macOS and Linux terminal snippet through an explicit Bash boundary so the copied commands work unchanged from Fish, Zsh, or Bash.
- Correct firewall navigation to the standalone Firewalls item in the left Cloud menu and call out that it is not under Security.

## 0.1.46 - 2026-07-20

- Replace the abstract Hetzner prerequisite text with a four-stage setup assistant that opens at the first missing API, SSH-key, firewall, or Pharos-selection task.
- Give beginners exact Hetzner click paths and separate macOS and Linux key-pair commands while copying only static safe commands and never accepting a token, private key, passphrase, or source address.
- Detect existing provider resources, keep official reference links and installation-specific secure handoff, explain the firewall source lookup and no-billing finish check, and retain full viewer and responsive behavior.

## 0.1.45 - 2026-07-20

- Materialize the pushed annotated tag object inside the release checkout before enforcing the semantic-release gate, preserving immutable tags while allowing a verified release to publish.

## 0.1.44 - 2026-07-20

- Add a generic in-product guide below Hetzner Cloud settings for creating a project-scoped Read & Write API token, preparing a Linux-executor SSH key, and defining a least-privilege bootstrap firewall.
- Link to current official Hetzner instructions, route managers to each installation's secure credential workflow, and explain how to refresh empty location, key, or firewall choices without placing secrets in Pharos.
- Cover manager and viewer access, responsive presentation, prerequisite ordering, installation-neutral wording, and secret-safe boundaries with focused regressions.

## 0.1.43 - 2026-07-18

- Keep the authenticated read-only Hetzner Cloud connection test available while managed execution is disabled, without exposing Add server or paid-review actions.
- Make current `PHAROS_HCLOUD_EXECUTE=0` state fail closed even when fresh evidence was recorded while execution was enabled, and cover the read-only requests and disabled gate with focused regressions.

## 0.1.42 - 2026-07-18

- Persist an exact, secret-free Hetzner Cloud plan with server name, current gross prices, hard caps, project and resource selectors, a non-secret credential binding, ownership labels, a one-server maximum, and a short expiry before any paid action is available.
- Require the authenticated operator to authorize that exact digest in a separate attended step, then revalidate live credentials, catalog facts, image, SSH key, firewall, prices, complete project inventory, and the bound server facts immediately before one single-use create request.
- Require a checksummed, store-bound durable job sidecar, reserve the project across restart while any attempt is unresolved, pin one no-retry/no-redirect credential snapshot per provider operation, reconcile uncertain results without replay, and allow separately confirmed cleanup only with exact ownership evidence, including safe recovery after credential or operator rotation.

## 0.1.41 - 2026-07-15

- Animate the sidebar lighthouse with a compact, silent native video while preserving the existing still image as the loading and playback fallback.
- Add one browser-local Still sidebar image switch under Settings; motion remains the default and the preference survives navigation and refreshes.
- Avoid hidden work by skipping motion on compact layouts, reduced-motion or data-saving connections, pausing it in background tabs, and serving a 329 KB versioned asset with no audio stream.

## 0.1.40 - 2026-07-15

- Add a reduced Hetzner Cloud connection screen with only API connection, SSH key, and firewall checks; region and provider choices stay behind Connection details until they need attention.
- Test the provider through read-only official API calls, keep the token in the Janus and agenix file boundary, persist only safe evidence, and block creation when connection or catalog evidence is stale.
- Load current locations, available server plans, and project prices into Add server instead of relying on a fixed plan, then validate the exact choice again before the separate paid-creation confirmation.

## 0.1.39 - 2026-07-15

- Add one reduced Provider connections screen under Settings, with a compact managed-or-guided status and one clear next action for Hetzner Cloud, netcup, AWS, Google Cloud, and Oracle Cloud.
- Open secure Hetzner setup through Janus using value-free metadata only, and keep provider credentials out of Pharos pages, browser state, responses, and deployment files.
- Send an interrupted Add server flow to the exact provider setup page and return to the same step, while keeping unsupported or eligibility-dependent providers on honest two-step guided paths.

## 0.1.38 - 2026-07-14

- Apply color, host type, and alert choices on native non-Nix hosts through the heartbeat they already send, with no inbound listener or additional operator setup.
- Keep the selected values in private host-owned service state and confirm them only after the host reports the applied settings on its next heartbeat.
- Reuse the exact narrow Nix host-settings schema, reject commands and unknown fields, and preserve the last valid local settings when a response is malformed, mismatched, oversized, or cannot be written safely.

## 0.1.37 - 2026-07-14

- Open Add server with only two obvious choices: create a new server or connect one that already exists, using centered Pharos-style icon controls on desktop and mobile.
- Present one decision per step with predictable Back navigation, while keeping provider templates, connection facts, and technical checks out of sight until that path needs them.
- Preserve guarded provider readiness, existing-host preflight, explicit confirmation, setup progress, and recovery behavior without the previous lifecycle chips, duplicated footer controls, or all-at-once form.

## 0.1.36 - 2026-07-14

- Treat a Workstation host type as an explicit expected-offline policy: Fleet and Map retain the true Down state while Alerts, Activity, and outbound silent-heartbeat notifications omit that expected outage.
- Keep Server behavior unchanged, preserve the existing manual Down-alert preference, and continue surfacing backup, Nix freshness, kernel, and service warnings independently of host type.
- Explain the automatic Workstation policy in Host Settings with a disabled Down-alert control while preserving the user's manual preference for a future switch back to Server.

## 0.1.35 - 2026-07-14

- Keep declared-host removal pending until both the reviewed nixcfg declaration and the Janus-owned host credential are retired; removing a manifest alone no longer reports success.
- Add a separate machine-authenticated retirement-owner lease that can execute only an already approved host retirement, never return credential material, and cannot retire its own owner host.
- Show credential retirement as a persisted checklist gate with waiting, running, action-required, retry, and complete states while preserving typed failure evidence and the original operator intent.

## 0.1.34 - 2026-07-13

- Keep the running workflow step visibly active with a low-frequency stepped indicator that avoids continuous full-dialog compositing and honors reduced-motion preferences.
- Use one replaceable timer and one abortable request for Fleet and Host Settings workflow polling, with bounded retry delays and cleanup on close or navigation.
- Pause workflow polling and animation while hidden or offline, then refresh once immediately when the page becomes visible, focused, or connected again.

## 0.1.33 - 2026-07-13

- Add safe run, host, timing, duration, and execution-location metadata to the shared persisted checklist used by settings, update review, apply/restart, removal, and recovery workflows.
- Allow operators to cancel an update review only before attended confirmation, persist the cancellation, release host and fleet gates, and reject late target-agent results without authorizing a live change.
- Link guarded-action Activity rows to their exact saved workflow, reopen the same run after refresh, and expose the single running step with accessible busy and current-step semantics.

## 0.1.32 - 2026-07-13

- Preserve the exact guarded-action lease phase across Pharos restarts and lease expiry so post-reboot verification can never be replayed as a second apply.
- Allow only one poller to claim a resumed action, reject inconsistent persisted lease state, and retain typed timeout plus original apply-failure evidence through store reloads.

## 0.1.31 - 2026-07-13

- Persist a typed, value-free failure gate for guarded host actions so recovery shows the exact verification stage that stopped without exposing command output, machine paths, or opaque identifiers.
- Distinguish recovery of the exact reviewed system from verification of a newer trusted deployment while preserving the original failure and preventing a second switch or restart.
- Show a lightweight activity indicator only on the checklist step that is currently running, expose its busy state to assistive technology, and honor reduced-motion preferences.

## 0.1.30 - 2026-07-13

- Add one persisted, plain-language execution checklist for host settings, fleet update proposals, guarded update/restart, host removal, and recovery, with clear waiting, confirmation, action-required, completed, stopped, and recovered states.
- Keep technical evidence in a sanitized Advanced history that excludes credentials, machine paths, opaque identifiers, and command output while preserving operator, host-agent, heartbeat, and Pharos audit events.
- Reconcile post-confirmation failures in the original run using fresh live and current-kernel evidence; the target-local recovery branch verifies the existing result and never requests a second switch or reboot.
- Record workflows before external dispatch so nixcfg rejection remains visible at the exact failed step, and pause expensive Fleet heartbeat work while dialogs or background tabs are inactive.
- Resolve each workflow type from its newest run so a successful retry or recovery supersedes older failure state, and use the same workflow identity for accurate Activity labels.

## 0.1.29 - 2026-07-13

- Ask what happened to a host before removal and record whether it was destroyed, left unmanaged, or rebuilt with an already onboarded successor.
- Keep runtime-only removal local while declaratively managed hosts require a fixed, review-only nixcfg cleanup request; operating system type alone never implies nixcfg ownership.
- Revoke reports through a durable retirement record, expose lifecycle intent in Activity and the fleet API, and migrate older removal records conservatively to unmanaged without exposing credential material.

## 0.1.28 - 2026-07-12

- Let operators retry the latest failed pre-change host review from the existing action dialog after its cause is corrected, while preserving the failed attempt and linking the new review to it.
- Keep retries fail-closed: only review failures before confirmation are retryable; failures after confirmation require manual recovery and cannot silently start another live change.
- Make each host's latest guarded attempt control the fleet gate, validate retry relationships in durable state, and prevent bypassing a recorded failure with an unrelated new review.

## 0.1.27 - 2026-07-12

- Add one shared, accessible per-host Actions menu to Fleet cards and rows, with pending-change review, safe technical details, and contextual controls that appear only when their guarded backend is prepared.
- Add review-only fleet update dispatch, target-local update/restart jobs with exact leased phases and attended confirmation, and typed host removal that revokes reports without deleting the server or its data.
- Persist guarded actions and retired-host tombstones transactionally, expose sanitized progress in Fleet and Activity, and fail closed when authorization, backup, validation, persistence, or fresh post-restart kernel evidence is missing.

## 0.1.26 - 2026-07-12

- Rebuild Fleet's list mode as a compact six-column counterpart to the grid cards, with shared host identity, attention, freshness, heartbeat signal, Backup, and Settings components.
- Keep rows at a stable scanning height while Backup and Settings disclose labels on hover or focus, and replace wrapped last-seen sentences with compact values that still reveal historic heartbeat detail.
- Preserve sorting, search, summary filters, signal-window controls, setup/onboarding rows, live refresh, and narrow-screen use with horizontal overflow contained inside the list surface.

## 0.1.25 - 2026-07-12

- Keep the oldest visible heartbeat centered four pixels inside the timeline so the pulse fade always begins inside the card and retains its requested four-pixel lead-in, including full-window histories.

## 0.1.24 - 2026-07-12

- Keep Backup and Settings as centered icon-only host-card actions at rest, with smooth label disclosure on hover and keyboard focus while preserving state tint and pending-change affordances.
- Keep the Settings glyph stable when a change is waiting, remove the duplicate pending marker, and make the single plain-language waiting line open the correct host settings directly.
- Start the heartbeat pulse inside the visible history, just before its oldest mark, and emphasize the segment leading to the current heartbeat without clipping the card.

## 0.1.23 - 2026-07-11

- Add a versioned, sanitized kernel-posture report that compares the running kernel with the current NixOS generation without transmitting store paths or opaque identifiers.
- Show only actionable pending-restart state in Fleet, with a plain-language running-versus-ready disclosure and one warning in Alerts and Activity.
- Fail missing, malformed, inaccessible, or ambiguous kernel observations safely to unknown, cover the native NixOS path in KVM, and never reboot a host automatically.

## 0.1.22 - 2026-07-10

- Load nixcfg's exact all-host preference registry as the authoritative declared-settings layer, with generated host manifests as fallback.
- Show registry-only declarations for every permitted host in Fleet and Agora while keeping beacon reports as the sole source of applied state.
- Keep the merge-to-host-rebuild boundary explicit: reading a merged declaration never triggers or implies deployment.

## 0.1.21 - 2026-07-10

- Dispatch Nix host color, host type, and alert preferences through nixcfg's fixed guarded workflow using an opt-in, file-only Actions credential; Pharos never writes git or deploys a host.
- Keep requested, declared, and beacon-applied settings separate in the Fleet API and UI, with a compact change-waiting state that never presents a pending color as live.
- Let the beacon validate and report its host's applied preferences from the shared `inspr.pharos.host-preferences.v1` registry while rejecting unknown fields and retaining its last valid state on read failures.
- Add the NixOS preference-file option and KVM coverage for the complete declared-file-to-beacon-to-Pharos report path.

## 0.1.20 - 2026-07-10

- Move each host's backup posture into a compact, clickable Fleet header chip beside Host settings, with distinct protected, unreported, stale, and failed shield states.
- Open Backups already filtered, highlighted, and scrolled to the selected host while preserving the existing detailed backup rendering in Fleet list view.
- Keep backup chips synchronized with live host reports without reloading the Fleet page.

## 0.1.19 - 2026-07-10

- Replace the dense Agora mini-app with shared Pharos navigation, one host selector, one color task, and collapsed declarative details that also work on narrow screens.
- Add host-owned color and alert preference requests with explicit pending-versus-applied state; monitoring changes only after the host reports the applied preference.
- Let applied host preferences mute down, backup, or Nix-freshness attention in Fleet, Alerts, and Activity while keeping a visible muted marker on Fleet cards and rows.
- Keep Fleet mute markers synchronized through the existing background refresh without exposing pending requests or credential material.

## 0.1.18 - 2026-07-10

- Move release history into a body-level portal above Fleet cards, map controls, tables, and every other page surface.
- Initialize release history from the shared sidebar on every route, with working close-button, backdrop, Escape, focus restoration, and scroll locking behavior.

## 0.1.17 - 2026-07-10

- Add an auth-guarded, explicitly confirmed cleanup endpoint that can delete only the single validated Hetzner server persisted on an eligible setup job.
- Persist proven deletion as an idempotent, rollback-compatible terminal outcome while uncertain provider results remain cleanup-needed with safe recovery guidance.
- Replace the provider-created result with the imagegen-designed focused flow: one primary setup action, collapsed recovery options, confirmation-gated deletion, and clear deleted state.
- Keep pending and cleanup-needed setup jobs reopenable from fleet cards and rows after a browser restart.

## 0.1.16 - 2026-07-10

- Deliver NixOS beacon token files through a per-service systemd credential so the root-only source remains protected while the unprivileged beacon can authenticate.
- Add a KVM-backed NixOS integration check that performs runtime registration and waits for a real authenticated first heartbeat in Pharos.
- Keep test-only Nix files out of the Rust package source closure so integration fixture changes reuse unchanged application packages.

## 0.1.15 - 2026-07-10

- Reworked new-server review into a focused, imagegen-designed summary with server, setup, and post-setup intent visible while technical provider details stay collapsed.
- Added safe provider-readiness feedback without returning API tokens, resource names, private key material, or other runtime secret references to the browser.
- Resolve the configured Hetzner SSH public key and reviewed firewall before server creation, attach their provider IDs to the create request, and fail before create when either prerequisite is missing.
- Route manual/free-tier provider choices into existing-host import instead of submitting an unsupported provider create job.
- Documented the runtime-file credential, existing public-key, and pre-reviewed firewall requirements for self-host operators.

## 0.1.14 - 2026-07-10

- Persist the created Hetzner server, provider location, and validated public SSH destination on the tracked setup job.
- Add a protected NixOS bootstrap handoff that keeps beacon credentials out of job data, command arguments, and Nix evaluation.
- Replace the completed provider form with a focused server-created screen that leads from creation through Pharos install to the first heartbeat.
- Fail closed on unsupported provider inputs and require cleanup review when a server exists but no usable public IPv4 address is returned.

## 0.1.13 - 2026-07-10

- Added a guarded Linux-side `nixos-anywhere` helper for the existing-host NixOS path, using strict SSH trust, preserved host keys, and post-install service verification.
- Passed the one-time beacon token through a private `--extra-files` tree instead of command arguments or Nix evaluation, keeping it out of the Nix store.
- Linked NixOS setup jobs to the concrete helper and first-bootstrap token path, with a follow-up migration to agenix or Janus after the first heartbeat.
- Added a CI dry-run contract for the helper and refreshed the README to reflect production strict-token ingestion.

## 0.1.12 - 2026-07-10

- Added an opt-in, fail-closed native systemd executor for existing-host onboarding after successful SSH/preflight review.
- Kept raw beacon credentials out of process arguments, persisted jobs, and logs: the one-time value travels only over SSH stdin into a root-owned runtime env file.
- Refused unknown SSH host keys, missing runtime references, unsupported routes/architectures, and implicit token-file rotation before changing a target.
- Required a heartbeat at or after the current wait state so old host data cannot falsely complete a new onboarding job; a valid heartbeat can resolve an uncertain install result.
- Bundled the portable systemd installer in the released container and documented the advanced self-host executor contract while leaving it disabled by default.

## 0.1.11 - 2026-07-10

- Added a separate self-host Docker Compose template for running the released Pharos image outside the Markus-owned nixcfg deployment.
- Documented the minimum self-host runtime environment, OIDC/operator gate, strict beacon token gate, and first-run config validation.
- Kept committed self-host config value-free: runtime tokens and tenant-specific values stay in the operator environment or secret manager.

## 0.1.10 - 2026-07-10

- Added access intent to setup jobs so new-host and existing-host onboarding record who should see the host after first heartbeat.
- Exposed access policy choices in the setup assistant alongside backup and location intent.
- Render setup access intent on pending setup cards and include it in setup search text.

## 0.1.9 - 2026-07-10

- Fail closed before automated existing-host handoff unless SSH plus required preflight checks are verified.
- Keep failed existing-host preflight context on the tracked job so operators can see why no handoff was recorded.
- Added tests for missing and failed preflight blockers before native or NixOS bootstrap handoff.

## 0.1.8 - 2026-07-10

- Persist existing-host setup context on tracked jobs: SSH route, selected bootstrap method, preflight summary/checks, and non-secret verification steps.
- Require a non-secret SSH target before recording automated existing-host bootstrap handoffs.
- Render the saved existing-host context in the setup assistant job status so operators can see what Pharos is waiting for without exposing tokens.

## 0.1.7 - 2026-07-09

- Reconcile tracked setup jobs after the first runtime heartbeat: jobs move to backup-pending when backup work remains, or complete when the selected backup policy does not block onboarding.
- Complete backup-pending jobs once Pharos receives backup observation evidence from the runtime host.
- Keep setup job polling and Alerts/Activity aligned with the persisted job state instead of hiding first-heartbeat jobs without closing them.

## 0.1.6 - 2026-07-09

- Added a real Hetzner Cloud create executor behind setup jobs, gated by explicit runtime config and complete create inputs.
- Persisted safe provider progress: provisioning, bootstrapping handoff, waiting for heartbeat, and cleanup-needed recovery when provider state is uncertain.
- Extended the new-host assistant to send host, location, server type, image, and SSH key reference without collecting provider credentials in the UI.

## 0.1.5 - 2026-07-09

- Changed existing-host NixOS/native bootstrap jobs from generic failed executor state to an explicit runtime-credential handoff.
- Kept Janus/dev-local beacon credential creation outside the UI response: no raw tokens, token files, env contents, or hashes are rendered by setup jobs.
- Existing-host jobs now remain visible while waiting for the first heartbeat after approved credential handoff and beacon start.

## 0.1.4 - 2026-07-09

- Added Oracle Always Free and Google Cloud free-tier lab import templates.
- Kept lab VMs provider-neutral: create externally, verify pricing/limits/capacity at runtime, then import through existing-host onboarding.
- Avoided promising permanently free capacity or collecting cloud credentials for lab templates.

## 0.1.3 - 2026-07-09

- Added an explicit Netcup manual-import setup template.
- Kept Netcup server creation, billing, rescue/ISO, snapshot, and SSH preparation as external operator steps.
- Linked Netcup to the existing-host import/bootstrap contract without introducing provider credentials or unsupported automated ordering.

## 0.1.2 - 2026-07-09

- Made existing-host onboarding collect SSH user and heartbeat cadence explicitly.
- Hardened preflight parsing so pasted `user@host:port` SSH targets probe the host correctly.
- Persisted non-default heartbeat cadence into tracked setup jobs and handoff text.

## 0.1.1 - 2026-07-09

- Added read-only existing-host backup signal detection during setup preflight.
- Surface detected backup tools as setup evidence so operators can choose managed-elsewhere, Pharos enrollment, or deferred backup handling deliberately.
- Kept backup facts sanitized: no command output, credentials, repository paths, or raw runtime values are stored or shown.

## 0.1.0 - 2026-07-09

- Added a visible dashboard version badge and release-history dialog.
- Added build-time version and Git commit reporting through `/version`.
- Documented the release discipline: bump `VERSION` and update this changelog before every production deploy.
- Kept the operator-facing dashboard behavior unchanged while making deployed builds easier to identify.

## 0.0.1 - 2026-07-08

- Shipped the Pharos fleet dashboard baseline with OIDC-gated operator routes.
- Added host cards, map, alerts, backups, activity, Agora host settings, and heartbeat history.
- Added beacon token enforcement migration support, including local, dual, and Janus sidecar modes.
