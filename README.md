# Evidence MCP

**Don't trust an AI coding agent's claim. Verify its evidence.**

Evidence MCP is a Model Context Protocol (MCP) server that turns claims such as
"tests pass" or "bug fixed" into structured, locally stored, re-checkable
evidence bundles for AI coding agents.

- **Sandboxed command execution** — commands run by the server record the real
  exit code, output and duration (`server_executed`); commands merely reported
  by an agent stay explicitly `unverifiable`.
- **Git and file integrity** — branch, HEAD and working-tree state plus SHA-256
  file snapshots; changed files or a moved HEAD mark a bundle `stale`/`failed`.
- **AST semantic diffs** — structural symbol parsing and breaking-change
  detection across multiple languages, compared against Git HEAD.
- **Supply-chain evidence** — CycloneDX SBOM, SLSA v1.0 provenance, Ed25519
  attestations, Sigstore Rekor transparency-log support and SARIF export for
  GitHub Code Scanning.
- **Declarative policies** — `evidence.policy.json` rules enforced in CI via
  the included GitHub Action (`action.yml`).
- **Client setup** — configuration generation for MCP clients such as Claude,
  Cursor, Gemini and Cline.

## Tech stack

TypeScript 5 (strict) on Node.js, MCP SDK, Vitest. Zero runtime dependencies;
cryptography uses native Node.js primitives. Source in `src/`, tests in
`test/`, examples in `examples/`, docs in `docs/`.

## Quick start

```bash
git clone https://github.com/mokashreef/Evidence-MCP.git
cd Evidence-MCP
npm install
npm run build
npm test
```

Then register the built server (`dist/index.js`) with your MCP client, or use
the CLI (`evidence-mcp init`, `evidence-mcp client config <client> --write`).

## Links

- Website: https://mokashreef.github.io/Evidence-MCP/
- Releases: https://github.com/mokashreef/Evidence-MCP/releases

## Author

Built by **mohammad abu kashreef**, founder of Code Elta6ur
(https://mohammad.code-elta6ur.com/).

## License

MIT — see [LICENSE](LICENSE).
