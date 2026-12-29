# Public interactive demo

[Open the public demo](https://rismondo-net.github.io/VERNIMP/). It runs the shipped console as a viewer with fictional records from the shared `?sample` fixture. The banner links to four examples.

- **Failed VPN delivery** shows version 2 configured and version 1 still served. Compare the fingerprints, then check the service and its binding before retrying delivery on a real server.
- **Renewal verified in two places** shows the firewall’s third version on both HTTPS listeners. Expand each place to compare the live checks.
- **Unmanaged certificate** opens Discovery. Open `archive.example.test` to see where it was found. VERNIMP does not renew it.
- **SCEP and EST devices** lists certificates issued to a switch and a printer. The devices hold their keys. Issuance does not establish that they installed the certificates. **Settings → SCEP and EST** shows the profiles and enrollment history.

## Run locally

From the repository root with Node.js 24 installed:

```sh
node tools/public-demo.mjs preview
```

Open `http://127.0.0.1:4173/VERNIMP/` and stop it with Ctrl+C. A different port can follow `preview`. The loopback server mirrors the GitHub project prefix and serves the same static files as the Pages build. It works without internet access. Once the files load, navigation and interactions require no further requests.

```sh
node --test web/brand/_review/public-demo.test.mjs
node web/brand/_review/public-demo-walk.mjs
node tools/public-demo.mjs build
```

The contract and walk use [the console harness](../web/brand/_review/browser.mjs). It automatically selects installed Microsoft Edge on Windows or headless Google Chrome at `/opt/google/chrome/chrome` on Linux. Use the same commands on either system. The walk verifies the first-visit path and keyboard focus, opens every page a link leads to, presses each kind of enabled control in the page area and in the first dialog it opens, fails on any field for a password, a secret or a file, and looks at the menu and settings pages in both themes at 1280, 800 and 390 pixels. It does not go through the header, the account menu or a dialog opened from a dialog; the rule for secret fields applies there too. It also checks the request log and that the page's policy refuses connections and forms. It uses test release metadata and writes screenshots under `dist/public-demo-shots/`, or into the directory given as its argument. The build alone produces `dist/public-demo/`. It uses Node's built-ins and does not install dependencies. A local build displays **Local working tree build**.

The artifact contains the console assets, its sample fixture and the license files. The build concatenates the shipped cause fragments in filename order, as the Go server does. The public entry always uses the fixture, including when opened without a query string. The fixture marks every change as not allowed for the viewer, so action buttons are disabled or left out. The API client refuses writes and has no live fallback in this entry. Its content security policy blocks API connections and form submission. No field of the demo takes a password, a secret, a key or a file: one rule in `app.js` watches the whole page and puts a sentence in place of any form that has such a field, whichever view draws it. A field that is already disabled is replaced alone. The theme and table preferences are browser-local.

Only the attribute `data-public-demo`, which the build writes into its own copy of `index.html`, turns the demo on. The console of a server does not have it. No address, stored value or server answer can set it.

## Update the fixture

When a console view or API response changes, update the corresponding answer in [the shared fixture](../web/static/sample.js). Match the current [API contract](../api/openapi.yaml), keep hostnames under `example.test`, and use only synthetic IDs, timestamps and fingerprints. Generate related detail and list rows from the same records so a delivery, job, alert and certificate agree. Give every link in the demo a sample destination. For a new operation, add read-only evidence the visitor can inspect.

Extend [the demo contract](../web/brand/_review/public-demo.test.mjs) when those relationships change. Its browser tests open the built files and check the start without a query, missing sample data, the MCP tokens and every way of drawing a secret field. Pull request CI runs it with the console tests. It does not run the browser walk, so run that before a release and after navigation or layout changes. The existing `samples` part of `web/brand/_review/check.mjs` compares sample responses against a local test server when working on API shape changes.

## Release and rollback

The [Public demo workflow](../.github/workflows/public-demo.yml) accepts a release tag in a manual dispatch from `main`. It checks that GitHub has a published stable release for that exact `vMAJOR.MINOR.PATCH` tag. It then checks out the tag and builds the UI and fixture from that checkout. A second job runs the contract on the commit that was built, and nothing is deployed unless it passes. The banner displays the tag and the short commit. The source notice has the full commit. The deploy job requires an explicit `publish` selection. Without it, the build remains an artifact of the workflow run and no page changes.

The public checkout contains the [release packaging script](../tools/package.ps1) and published GitHub releases. It lacks the publishing workflow or command that creates those releases. GitHub suppresses most downstream workflow runs for events generated by `GITHUB_TOKEN`, including `release: published`. The manual release handoff works regardless of which token or tool publishes the release. If the release publisher is later integrated, have its successful publication step call `workflow_dispatch` for this workflow with the released tag. That event is an explicit exception to token-event suppression. Give the publisher only the workflow permission it needs for that dispatch. [GitHub event and token rules](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)

The release owner dispatches this workflow after each stable release is published. To rebuild, select the same release tag. To roll back, select the last known-good stable tag that contains the demo builder and fixture contract. Releases predating the demo cannot build it. Check the displayed tag and commit after each deployment.

## Capture the documentation images

Use the repository root on Linux with the Go toolchain from `go.mod`, Node.js 24, Google Chrome, Liberation Sans and Liberation Mono. Keep the same Chrome and font versions for pixel comparisons. The tool starts a disposable development server on loopback. It needs no existing server or account.

```sh
node tools/public-demo-screenshots.mjs
node tools/public-demo-screenshots.mjs --check
```

The first command serves the assembled local build on loopback. It captures Overview, the certificate list with the details of one entry, the firewall certificate, successful and failed deliveries and Discovery. The administrator, setup guide and agent steps use the console on the development server with synthetic API data. The tool crops forms, dialogs and the successful live check to the relevant panel. Both themes at 1280 pixels wide go to `docs/images/`, and review copies at 390 pixels wide go to `dist/public-demo-review/` only. Override the two directories with `--out DIR --review DIR`. The clock is fixed at 12:00 UTC on 15 December 2026, the locale is en-US and the scale is 1. Each line prints the source revision, SHA-256 and path. A modified checkout is labelled. Check mode captures into a temporary directory, compares each PNG byte for byte and exits nonzero for missing or changed files. It leaves both sets of originals alone. Make the review copies first on a fresh checkout.

For each new image, verify its origin and licence before adding its repository-relative path to `artwork` in [the origin check](../internal/archtest/licenses_test.go). The images are VERNIMP console screenshots with fictional data. Keep review copies out of Git. Use alt text that explains what the screenshot demonstrates, for example “The firewall serves version 3 on both the administrative listener and the authentication portal.”

## For each stable release

1. Compare changed API answers with the fixture and run `node --test web/brand/_review/public-demo.test.mjs`.
2. Run `node web/brand/_review/public-demo-walk.mjs`. Inspect the four examples, keyboard focus, the banner and the source notice.
3. Follow [installation](installation/README.md) from a fresh setup link. Run `node --test web/brand/_review/first-administrator.test.mjs web/brand/_review/public-demo-first-run.test.mjs`. The development appliance uses Lab for loopback. Verify Staging on a private test service separately.
4. Capture and check the images with the commands above. Review both widths and themes, then run `go test ./internal/archtest`.
5. After publication, run **Public demo** on `main` for the tag with **publish** cleared. Check the artifact, dispatch again with **publish** selected and confirm the live tag and commit. Record the previous working tag for rollback.
