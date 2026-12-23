# Agents and MCP demo

The agent/MCP demo: an npm workspace that uses the TypeScript SDK
([poc-sdks/typescript](../../poc-sdks/typescript/README.md)). The idea it follows is
"AI agents and MCP" in [Where this could go](../../docs/directions.md).

| Folder | What it holds |
|---|---|
| [mock-github-mcp](mock-github-mcp/README.md) | mock GitHub MCP server (+ docs server), stdio, demo agent target |
| [pi-extension](pi-extension/README.md) | pi extension: stamps MCP calls, verifies responses, tracks influence |
| [eval](eval/README.md) | runs the agent many times per setting, scores from the outcome log, verify |
| [demo-ui](demo-ui/README.md) | local web page: one run at a time, evidence per call, results folders |
| `scenarios/` | scenario folders: repositories, planted text, scoring data |
| `policies/` | the client and server route policies that `setup-demo` signs |
| `scripts/` | `setup-demo`: throwaway demo keys and policies in `.demo/` (git-ignored) |

## Running it

The demo needs Node 22.19+ and Ollama. `./run agents-mcp` from the repository root
installs everything, sets up the demo keys and starts the page. By hand, install
the SDK first, because the packages here link it with `file:` paths:

```bash
(cd ../../poc-sdks/typescript && npm ci)
npm ci
npm run setup-demo
npm test
```

`npm run demo` opens a local page for one run ([demo-ui](demo-ui/README.md)).
`npm run eval -- --model ollama/<model>` repeats the runs and writes a results table ([eval](eval/README.md)).

## Protocol version 5

The SDK and this demo speak protocol version 5 ([spec](../../poc-sdks/spec/README.md)):

- **Every stamp names its receiver.** The run's origin names `pi`, a call names `mcp:<server>.<tool>`, a
  response chain ends at `pi`, the client that made the call, and a local step names `local:<tool>`. A chain
  sent anywhere else is refused `BINDING_MISMATCH`. The receiver names the tool, so the HTTP form
  `service#operation`, where a service names its handlers, is not used here; the MCP profile has no operations
  ([Operations](../../README.md#operations)).
- **Objects as tokens.** A call's chain, proof and blocks, the attestation or verdict on its result, and the
  handshake's request and reply each travel as a token, the base64url of the object's JCS bytes, and the SDK reads
  each from those bytes, never through the MCP transport's JSON parser. The evidence file keeps each token as sent
  or received, so `npm run verify` reads the bytes the live check read.
- **Influence is an extension.** Each stamp commits to a block of its own, and a call carries its chain's blocks in
  `paztport/extensions` ([blocks](../../poc-sdks/spec/wire.md#blocks)). Influence is the extension `influence`
  ([influence.md](../../poc-sdks/spec/influence.md)), each hop's entries in its own block: the run's origin names it
  with no entries, pi's block holds every entry the session has recorded, and the server's last block on a response
  holds the label for the result. The extension and the mock server both act on `influence`. The example config, and
  the configs the eval and the demo page write for runs with Paztport on, require it of the GitHub server, so the
  client calls that server only in an attested session whose reply lists it
  ([pi-extension](pi-extension/README.md#config)).
- **Keys name their suite.** Every key, in a key file, a keyring, a pin or the handshake, is a key text: the
  name of its signature suite, a `.`, and the key's bytes in base64url ([Suites](../../poc-sdks/spec/wire.md#suites)).
  Only `ed25519` is built. A key file or pin that names no suite, as `.demo` held before version 5, is refused by
  name, and the demo makes its keys again (below).
- **A stamp commits to the proof sent with it.** A call's stamp holds the hash of its route proof in `proof`, a
  local step's that of the proof recorded beside it (`""` for a tool the session does not list), and a response's
  entry stamp that of the server's proof ([The proof commitment](../../poc-sdks/spec/wire.md#the-proof-commitment)).
  A proof that was dropped, swapped or altered on the way, or in an evidence file, is refused `PROOF_MISMATCH`
  before the route is judged.
- **No transport peer here.** The SDK's verifier checks the sender a transport authenticated, and names it in
  every result. The MCP servers here run over stdio, which has no TLS, so there is no peer, and the peer check
  doesn't apply: attribution falls back to the chain's own rule.
- **Signed keyrings, pinned both ways.** `keyring.json` carries `sig`, the policy key's signature over it, and
  the extension sends it in the session request. The mock server pins the client policy key
  (`.demo/server/client-policy.pub`) and opens attested sessions only for it, as the extension pins the
  server's (`.demo/client/server-policy.pub`).

**Remaking `.demo`.** `./run agents-mcp` sets up the demo keys when `.demo` does not exist, and the demo checks
`.demo` each time it starts: it remakes the keys when a file is missing, does not read, or has a keyring, root or the
reply certificate within a day of expiring. Keys from before version 5 do not read: a keyring, a pin or a private
key file that holds a key naming no suite is made again with the rest. The server and the extension refuse to start
when a file there is missing or does not read, when the keyring has no `sig` or `client-policy.pub` is missing,
when a private key or a pin holds no key text or one they cannot use, or when a keyring, root or the reply
certificate has expired. A server or extension started by hand is not checked that way; make the keys again
with:

```bash
npm run setup-demo -- --force
```
