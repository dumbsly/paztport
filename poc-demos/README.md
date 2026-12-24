# Paztport demos

The demos only wire the SDKs ([poc-sdks](../poc-sdks/README.md)) together: the
services, transport plumbing, UI, fixtures and harnesses around them. Each has its
own README and builds on its own, but for req-to-deploy, which reuses the agents
demo's client harness and offline verifier from source and so needs agents-mcp
installed beside it.

- [java-mesh](java-mesh/README.md): a mesh of Spring Boot services on the Java SDK,
  with a responder that quarantines offending containers, and a support-assistant
  storyline across two organisations. `./run java-mesh` from
  the repository root builds and runs it (needs Docker).
- [envoy-gateway](envoy-gateway/README.md): Paztport at an Envoy Gateway edge, a Go
  `ext_proc` processor that stamps each request as the origin `edge`, its Helm chart,
  and checks on a local kind cluster against java-mesh's `orders` and `payment`.
  `./run envoy-gateway` from the repository root builds it, brings it up and runs
  the checks (needs Maven on Java 25, Docker, Go, kind, kubectl and Helm).
- [agents-mcp](agents-mcp/README.md): an agent and its MCP servers on the
  TypeScript SDK, with the evaluation and a local demo page. `./run agents-mcp`
  from the repository root sets it up and starts the page.
- [req-to-deploy](req-to-deploy/README.md): an agent takes a requirement from a
  ticket to production through a hosted code host and pipeline. Three MCP servers
  on the TypeScript SDK and four services on the Go SDK stand at the gates the
  organisation owns, and each attempt to do harm on the way is refused.
  `./run req-to-deploy` from the repository root builds it and plays every step on
  local processes (needs Maven on Java 25, Go and Node; no Docker, no model).
