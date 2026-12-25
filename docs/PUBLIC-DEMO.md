# Public interactive demo

The demo opens the shipped console in a read-only viewer session with the shared `?sample` fixture. A visitor can follow the VPN delivery failure from Overview to the system and delivery, compare the expected and served versions, and inspect the job steps. Every page that a viewer can open on a server also opens here, with the same fictional records. Pages the fixture has no records for, such as SCEP and EST profiles or agents, show their empty state.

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

The browser walk uses the repository's existing Microsoft Edge harness on Windows. It verifies the first-visit path and keyboard focus, opens every page a link leads to, presses each kind of enabled control in the page area and in the first dialog it opens, fails on any field for a password, a secret or a file, and looks at the menu and settings pages in both themes at 1280 and 390 pixels. It does not go through the header, the account menu or a dialog opened from a dialog; the rule for secret fields applies there too. It also checks the request log and that the page's policy refuses connections and forms. It uses test release metadata and writes screenshots under `dist/public-demo-shots/`, or into the directory given as its argument. The build alone produces `dist/public-demo/`. It uses Node's built-ins and does not install dependencies. A local build displays **Local working tree build**.

The artifact contains the console assets, its sample fixture and the license files. The build concatenates the shipped cause fragments in filename order, as the Go server does. The public entry always uses the fixture, including when opened without a query string. The fixture marks every change as not allowed for the viewer, so action buttons are disabled or left out. The API client refuses writes and has no live fallback in this entry. Its content security policy blocks API connections and form submission. No field of the demo takes a password, a secret, a key or a file: one rule in `app.js` watches the whole page and puts a sentence in place of any form that has such a field, whichever view draws it. A field that is already disabled is replaced alone. The theme and table preferences are browser-local.

Only the attribute `data-public-demo`, which the build writes into its own copy of `index.html`, turns the demo on. The console of a server does not have it. No address, stored value or server answer can set it.

## Update the fixture

When a console view or API response changes, update the corresponding answer in [the shared fixture](../web/static/sample.js). Match the current [API contract](../api/openapi.yaml), keep hostnames under `example.test`, and use only synthetic IDs, timestamps and fingerprints. Generate related detail and list rows from the same records so a delivery, job, alert and certificate agree. Give every link in the demo a sample destination. For a new operation, add read-only evidence the visitor can inspect.

Extend [the demo contract](../web/brand/_review/public-demo.test.mjs) when those relationships change. Its last tests open the built files in Edge: the start without a query, missing sample data, the MCP tokens and every way of drawing a secret field. It needs Windows with Microsoft Edge. Pull request CI runs it with the console tests. It does not run the browser walk, so run that before a release and after navigation or layout changes. The existing `samples` part of `web/brand/_review/check.mjs` compares sample responses against a local test server when working on API shape changes.

## Release and rollback

The [draft workflow](../.github/workflows/public-demo.yml) accepts a release tag in a manual dispatch from `main`. It checks that GitHub has a published stable release for that exact `vMAJOR.MINOR.PATCH` tag. It then checks out the tag and builds the UI and fixture from that checkout. A second job runs the contract on the commit that was built, and nothing is deployed unless it passes. The banner displays the tag and the short commit. The source notice has the full commit. The deploy job requires an explicit `publish` selection. Without it, the build remains an artifact of the workflow run and no page changes.

The public checkout contains the [release packaging script](../tools/package.ps1) and published GitHub releases. It lacks the publishing workflow or command that creates those releases. GitHub suppresses most downstream workflow runs for events generated by `GITHUB_TOKEN`, including `release: published`. The manual release handoff works regardless of which token or tool publishes the release. If the release publisher is later integrated, have its successful publication step call `workflow_dispatch` for this workflow with the released tag. That event is an explicit exception to token-event suppression. Give the publisher only the workflow permission it needs for that dispatch. [GitHub event and token rules](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)

After launch approval, the release owner dispatches this workflow after each stable release is published. To rebuild, select the same release tag. To roll back, select the last known-good stable tag that contains the demo builder and fixture contract. Releases predating the demo cannot build it. Check the displayed tag and commit after each deployment.

## Launch checklist

- Review the local diff and repeat the browser walk. Check the VPN outcome, search, dark and light appearance, the release banner and the license/source notice.
- After approval, land the reviewed changes and publish the first stable release containing them through the ordinary release process.
- Run **Public demo** on `main` with that tag and `publish` cleared. Verify the artifact and its source commit.
- After approval to enable hosting, select **GitHub Actions** as the Pages publishing source. Use the standard runner and the default GitHub-hosted project URL. Dispatch the same tag with `publish` selected. [GitHub Pages workflow setup](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)
- Confirm the deployment URL, test it in a fresh browser, and record the successful tag and commit for rollback.
- Once the URL works, add **Try the interactive demo** beside **Download a release** in the README's top navigation. Use the confirmed HTTPS project URL, expected to be `https://rismondo-net.github.io/VERNIMP/`.
