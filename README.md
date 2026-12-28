# Agentic Web Bench

Audit an agentic website in your browser, shrink failing runtime traces to minimal repros, and verify the fix before deploying. Built by BnC Studios for the Cognizant Open Agentic Web Challenge.

Instead of wiring up live LLM keys and hoping multi-agent sites do not leak secrets or loop forever, you can inspect any published site, trigger deterministic faults with zero API spend, and watch explicit consent gates block risky actions right in the page.

- **Audit Any Agentic Site:** Inspect a site's manifest, network, and links for missing CORS headers, broken agent routes, and common security blind spots. Click any entry in the bundled live directory snapshot to test a real site immediately.
- **Shrink Failures Without LLM Spend:** Inject faults like redirect hijacks, agent cycles, or private-context leaks into a local WebAssembly reference model. Automatically shrink failing runs to minimal reproducible seeds and compare before/after traces side by side.
- **Enforce Secret-Blind BYOK and Consent:** Keep optional API keys strictly in browser memory, pinned to the router you choose. Every local write or cross-origin action stops behind an explicit approval dialog showing destination, arguments, and limits.
- **Check Every PR in CI:** Run the same checks against pull requests and preview URLs using the included GitHub Action.

![Agentic Web Bench UI](docs/awb-ui.png)

## Quick Start

Requires Zig `0.17.1`. The repo has no hand-written JavaScript, HTML or CSS files: Zig generates the markup and styles, all page logic runs in `awb.wasm`, and `zig build web` copies Burin's small browser host next to it. The static output works at `/` or under a subpath.

```sh
zig build audit    # run format check, unit tests, and WebAssembly build
zig build web      # emit the static site into zig-out/web
zig build serve    # build and serve locally with a mock router
```

To check your site in GitHub Actions:

```yaml
on: push
jobs:
  awb:
    runs-on: ubuntu-latest
    steps:
      - uses: BnCStudios/agentic-web-bench@v0.1.1
        with:
          url: "https://your-site.example/"
```

## Contributing & License

MIT License. Built on BnC Studios' public MIT Zig libraries: `burin`, `sinebar`, `caisson`, and `sluice`.
