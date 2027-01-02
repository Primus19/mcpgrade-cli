# MCPGrade CLI and GitHub Action

Scan an MCP config for the OWASP MCP Top 10, fail the build on critical
findings, emit SARIF for GitHub Code Scanning, or run the drift gate
against committed pins. Zero dependencies, Node 20.

This is the public distribution of MCPGrade. The hosted product lives at
https://mcpgrade.io and the product source
repository stays private; this repo is synced from it per release and
carries only the CLI and the Action.

## CLI

```bash
git clone https://github.com/Primus19/mcpgrade-cli.git
cd mcpgrade-cli
node cli.js scan path/to/mcp-config.json
```

Try it on the bundled samples:

```bash
node cli.js scan examples/vulnerable.json   # grade F, exit 1
node cli.js scan examples/clean.json        # grade A, exit 0
```

Exit codes: 0 = no critical findings, 1 = at least one critical finding,
2 = the file is not an MCP config or cannot be parsed.

Other commands: `pin` (record a baseline), `check` (drift gate against
`.mcpgrade-pins.json`), `fix` (apply deterministic fixes and re-scan).

## GitHub Action

```yaml
name: MCPGrade
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  mcpgrade:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Primus19/mcpgrade-cli@main
        with:
          config-path: path/to/mcp-config.json
          sarif: "true"
          upload-sarif: "true"
```

Drift-gate mode:

```yaml
      - uses: Primus19/mcpgrade-cli@main
        with:
          config-path: path/to/mcp-config.json
          mode: drift-gate
          pins-path: .mcpgrade-pins.json
```

Note: `examples/vulnerable.json` is the product's labelled test config
with its fake credential values replaced by placeholders, so this
public repo carries no key-shaped strings. It still grades F.

## License

MIT. See [LICENSE](LICENSE).
