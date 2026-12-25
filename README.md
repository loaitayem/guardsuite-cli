# GuardSuite DevSecOps Playground

The free GuardSuite 1.0 playground audits one UTF-8 text file in your browser. Choose from six samples or paste, open or drop a file to see findings and a posture score. Each audit supports up to 300 lines and 24,000 bytes. The list shows up to eight findings in severity order, while every finding contributes to the score.

| Domain | Sample | Engine |
| --- | --- | --- |
| Environment | `.env` | EnvGuard |
| API contracts | OpenAPI 3.0 YAML | SpecGuard |
| CI workflows | GitHub Actions YAML | ActionGuard |
| Containers | Dockerfile | DockerGuard |
| Migrations | PostgreSQL or SQLite SQL | SQLGuard |
| Orchestration | Kubernetes YAML | KubeGuard |

The page loads its static assets from its own origin. Audit contents remain in browser memory. There are no uploads, analytics, persistent storage, third-party assets, or package installs. The external project and purchase links open only when selected, with no referrer. Findings are a first-pass review and can miss problems.

The [$29.00 Pro Offline CLI](https://loaitayem.itch.io/guardsuite-cli) adds repository scanning, full findings, CI gates and report files (HTML, SARIF, CSV and JSON). The playground and its browser bundle are free to use, not to resell. The separately distributed Pro CLI has a commercial license. Fabroq developed this project with AI assistance.

## Verify locally

Use Node.js 22+, the system `unzip` and `du`, and a locally installed Chrome. Set `CHROME_PATH` if Chrome is outside the default macOS path. The Chrome checks serve assets through the DevTools pipe and exercise both URL paths without opening a network socket.

```sh
node --test test/*.test.mjs
node scripts/sync-demo.mjs --check
node scripts/verify-chrome.mjs
node scripts/hygiene.mjs
```

`sync-demo.mjs` expects the read-only GuardSuite CLI source and its release ZIP in the sibling `guardsuite-cli/` folder with its six engine source folders alongside it. Set `GUARDSUITE_SOURCE` to point at that source tree from another checkout. The check compares the released engine to the upstream source build, verifies the pinned source and public bundle hashes, checks allowed modules, and compares both engines at runtime. It hashes the CLI tree before and after.

To reproduce the compact bundle, set `ESBUILD` to an existing standalone esbuild 0.25.12 binary and run `node scripts/sync-demo.mjs`. With `--check`, the same setting additionally byte-compares fresh compact output. The build splits one upstream dummy database URI after minification to keep credential-shaped literals out of the public bundle. Review provenance, run all checks and update the pinned hashes when intentionally changing the engine release.

For manual preview, run `python3 -m http.server 8000 --bind 127.0.0.1` and open `http://127.0.0.1:8000/`.

## Publish to GitHub Pages

Target repository is `loaitayem/guardsuite-cli`. Target Pages URL is `https://loaitayem.github.io/guardsuite-cli/`. After verification, copy this site folder into a clean checkout for publication. For a new repository, an authorized publisher can run the following from that copy.

```sh
git init -b main
git add .
git commit -m "Publish GuardSuite playground"
gh repo create loaitayem/guardsuite-cli --public --source=. --remote=origin --push
git push origin main:gh-pages
gh api --method POST repos/loaitayem/guardsuite-cli/pages -f 'source[branch]=gh-pages' -f 'source[path]=/'
```

If the repo or Pages source already exists, check its current branch and settings before applying changes. GitHub Pages serves the root of `gh-pages`. The `.nojekyll` marker preserves the files as-is and the relative assets support the project URL prefix.

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
