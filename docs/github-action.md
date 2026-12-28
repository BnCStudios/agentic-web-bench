# AWB GitHub Action

Audit your agentic website on every push: the Stage 1 file rules, plus the Stage 1 blind spots.

## Quick start

Save as `.github/workflows/awb.yml`. Replace `url` with your site folder.

```yaml
on: push
jobs:
  awb:
    runs-on: ubuntu-latest
    steps: [{ uses: BnCStudios/agentic-web-bench@v0.1.1, with: { url: "https://your-site.example/" } }]
```

To audit a build before you publish it, use `directory`:

```yaml
    steps:
      - uses: actions/checkout@v4
      # Build your site here.
      - uses: BnCStudios/agentic-web-bench@v0.1.1
        with:
          directory: dist
          fail_on_warn: "true"
```

## Inputs

Set exactly one of `url` and `directory`.

| Input | Default | Meaning |
| --- | --- | --- |
| `url` | `""` | Live site folder, the one that serves `agent-manifest.json`. |
| `directory` | `""` | Local static site folder, such as `dist` or `public`. |
| `fail_on_warn` | `"false"` | `"true"` fails the step on a WARN too. |
| `zig_version` | `"0.17.1"` | Zig release that builds the auditor. The source targets 0.17.1. |

## Outputs

| Output | Meaning |
| --- | --- |
| `result` | `PASS`, `WARN` or `FAIL`. An audit that could not run is a `FAIL`. |
| `summary` | One line, such as `AWB PASS - 0 fail, 0 warn, 30 pass, 14 info (https://your-site.example/)`. |

The job summary shows the counts by area, then each FAIL and WARN with its evidence and fix. Each check counts once, by its worst finding. INFO marks a rule that the published files cannot settle; it is not a pass.

## Badge

```markdown
[![AWB Stage 2](https://raw.githubusercontent.com/BnCStudios/agentic-web-bench/v0.1.1/web/awb-badge.svg)](https://github.com/YOU/YOUR-SITE/actions/workflows/awb.yml)
```

The badge is a fixed image and does not follow your results. Show it only while your audit passes, and keep the link to your workflow so readers can check. For a live status, use GitHub's own badge:

```markdown
![AWB](https://github.com/YOU/YOUR-SITE/actions/workflows/awb.yml/badge.svg)
```

## How it complements `check_site.mjs`

`conformance/check_site.mjs` is the official Stage 1 check, and judges run it. AWB does not replace it. Run both.

The official guide lists spec rules that [Stage 1 does not check](https://github.com/cognizant-ai-labs/agentic-web/blob/main/conformance/README.md#what-stage-1-does-not-check). AWB looks for evidence of them in your manifest, networks and action code:

| Spec | What AWB looks at |
| --- | --- |
| §3.1 | Argument validation, unknown outcomes, bounded execution, MCP approval |
| §3.2 | Exact network name, partner validation, private context, consent and budget at each hop |
| §4 | Visitor control of router and key, missing-key error, router pinning |
| §5 | Untrusted partner instructions, script integrity, redirects as new destinations, failing closed |
| §6 | Publisher-neutral code, agent cycles, visible errors |

| | `check_site.mjs` | AWB |
| --- | --- | --- |
| Stage 1 file rules | Yes, authoritative | Yes, its own implementation |
| Runs your agents in Chrome | Yes | No |
| Blind spots, §3.1 to §6 | No | Yes, by reading the files |

## Limits

- AWB reads code; it does not run your agents. A PASS means it found no problem, not that the runtime is proven safe.
- Action code is read from `actions.module` in the manifest. When the manifest names no module, as for a site whose actions are WebAssembly, the checks that need code are INFO.
- With `directory`, CORS and https are INFO, since only the real host can show them. Audit the live `url` after you deploy.
- When Chrome is on the runner, `awb-cdp` also opens the page. It types a synthetic key into a field marked `data-agent-check="key"` and looks for leaks. If the page has both `[data-role-id="save-button"]` and `dialog#awb-consent`, it clicks the button and declines. Checks that do not fit your page are INFO.
- It runs on Linux and macOS runners, x86_64 or arm64. The runner needs Python 3, which GitHub-hosted runners include.
