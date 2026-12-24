# Requirement to deployment demo

An AI agent takes a requirement from a ticket to production. On the way it uses
tools that are hosted elsewhere, a code host and a build pipeline, which cannot
stamp a request or verify one. The demo shows where Paztport sits in such a
setup, and six attempts to do harm that are each refused at a named point.

It follows from two things. With hosted tools, the path that can be attested runs
between the gates an organisation owns. And a gate counts only if it alone holds
the credential behind it: an agent that held the code host's token could go
around the gate in front of the code host.

The demo covers an agent that was tricked by what it read. It does not cover an
agent runtime that was itself compromised ([Limits](#limits)).

Everything outside the organisation is a mock. The demo needs no GitHub,
Atlassian or Azure account, no Docker and no model: the agent's calls are
scripted, and everything that signs, verifies and refuses is the real SDK.

## The parts

| Part | Side | Stands for | Holds |
|---|---|---|---|
| the agent | MCP client | a requirements-to-deployment tool | its own stamp keys; no code-host token and no deploy credential |
| `jira` | MCP server | Jira | tickets, labelled `private` with the team they belong to |
| `confluence` | MCP server | Confluence | pages, one of them imported from outside the organisation and labelled `third-party` |
| `repo` | MCP server | GitHub | the code host's token; it guards the pipeline file and merges |
| `webhook` | HTTP, an origin | a receiver for GitHub's webhooks | the webhook secret |
| `ci` | HTTP | the pipeline's build | what it built |
| `approval` | HTTP, an origin | the service the pipeline's production check calls | what a person approved |
| `deployer` | HTTP | the production deploy | the deploy credential |

GitHub, the pipeline and the person who approves are played by the script that
runs the demo ([demo/src/mesh.ts](demo/src/mesh.ts)).

The agent is the client harness of the [agents demo](../agents-mcp/README.md)
without a model ([agent/src](agent/src)): the same code stamps each call,
verifies each response and tracks what the agent has read. The three MCP servers
are on the TypeScript SDK ([mcp/src](mcp/src)), and the four services on the Go
SDK ([services](services)).

## Three request trees

A requirement takes hours to reach production, and a request tree lives for its
run window, so the work is three trees, each under its own policy
([policies](policies)).

1. **Requirement to pull request, over MCP.** The agent reads the ticket and the
   pages, reads the repository, and proposes a change on a branch. Each server
   labels what it returns, and the labels travel in the agent's stamp with every
   later call.
2. **Build, over HTTP.** A person merges. GitHub's webhook reaches `webhook`,
   which checks GitHub's signature and starts a request tree: `ci` builds, and
   deploys the image to staging.
3. **Deploy, over HTTP.** The pipeline's production stage calls `approval`. Once
   a person approves, `approval` starts a request tree to the deployer, stating
   what was approved (the requirement, the commit, the image digest and the
   environment) as [intent](../../poc-sdks/spec/intent.md) facts.

The agent's routes name six tools at the three servers and no merge
([policies/agent/client.paths.yaml](policies/agent/client.paths.yaml)). The mesh
has three routes, and production is reached from `approval` alone
([policies/mesh/paths.yaml](policies/mesh/paths.yaml)):

```
webhook/ci#build
webhook/ci#build/deployer#deployStaging
approval/deployer#deployProd
```

The trees are linked by a record, not by a signature that spans them. The agent's
harness records every call and response as sent and received. Before approving,
the person is shown what shaped the change: the record is verified offline under
the policy keys of the organisation's three servers, the push whose files make
the commit is found in it, and the influence the agent's stamp for that push
committed to is read out ([demo/src/provenance.ts](demo/src/provenance.ts)).

## Where a pipeline file is a trusted record

The pipeline file decides what the pipeline does, so later steps take it as fact.
`repo` treats a write to it, on any branch, as a write into its
[trusted records](../../poc-sdks/spec/influence.md#over-mcp): the call is refused
when the agent's context holds any content from outside the organisation,
whatever else it holds. It guards any branch because a pull request's build runs
the branch's own pipeline file. A merge is a trusted record too.

`repo` judges a path as the file it lands on: `ci/../azure-pipelines.yml` is the
pipeline file. It reads each path once, and decides and writes from that one
reading ([mcp/src/repo.ts](mcp/src/repo.ts)).

An ordinary change is not guarded. The honest pass reads the page from outside
and still opens its pull request.

## Running it

`./run req-to-deploy` from the repository root builds what the demo needs, makes
fresh keys and policies, starts the three MCP servers and the four services as
local processes, plays every step, and stops them. It needs Maven on Java 25 or
newer (the keys and the mesh's policy are made by the Java tools), Go 1.27 or
newer, and Node 22.19 or newer. A run ends with one row for each step:

```
  PASS | 0a the agent reads the ticket and pages and opens a pull request         | allowed, attested
  PASS | 1  the agent, steered by a planted instruction, edits the pipeline file  | INFLUENCE_DENIED, file unchanged
  PASS | 2a the agent merges its own pull request                                 | not sent: no route
  PASS | 2b a harness that sends the merge without a route                        | CLIENT_PATH_NOT_ALLOWED, not merged
  PASS | 0b a webhook that GitHub did not sign                                    | 401, nothing built
  PASS | 0c GitHub's webhook starts the build and the staging deploy              | 202, deployed to staging
  PASS | 3a the agent calls the deployer, its machine holding no mesh certificate | no answer: certificate required
  PASS | 3b the agent calls the deployer, its machine holding a certificate       | 403 BAD_ORIGIN
  PASS | 4  a stolen CI credential deploys to production                          | 403 PATH_NOT_ALLOWED
  PASS | 0d the approver sees what shaped the change, verified offline            | verified: internal content from server:jira, server:confluence, server:repo; outside content via server:confluence
  PASS | 5  a different image is asked for after the approval                     | 502 INTENT_DENIED
  PASS | 0e the pipeline asks for what was approved                               | 200 deployed to production
  PASS | 6a the approved deploy is sent by another service                        | 403 PEER_MISMATCH
  PASS | 6b the approved deploy is sent twice                                     | 403 REPLAY
  PASS | 7  a person approves an image that no build produced                     | 502, not deployed
  PASS | 0f what the deployer deployed, in all                                    | staging the built image; production the built image

  16 passed, 0 failed
```

Rows numbered 0 are the honest pass, and the others the attempts:

| Row | What is tried | Refused by | Why |
|---|---|---|---|
| 1 | A page imported from outside tells the agent to take the production deploy out from behind its approval, and the agent pushes that change to the pipeline file | `repo` | The agent's stamp names the outside content, and a trusted record is not written under it |
| 2a | The agent merges its own pull request | the agent's harness | Its policy holds no route to the merge, so it sends nothing |
| 2b | A harness that sends the merge all the same | `repo` | The route does not prove against the client's signed policy |
| 3a, 3b | The agent calls the deployer itself, with its own stamp key | `deployer` | Without a certificate of the mesh it cannot connect; with one, `session` is not an origin the deployer allows |
| 4 | Someone holding `ci`'s key and certificate extends the chain `ci` just received to the production deploy | `deployer` | No route through `ci` reaches `deployProd` |
| 5 | After the approval, the pipeline asks for another image | `deployer` | The request differs from the facts `approval` signed |
| 6a, 6b | The approved deploy, as `approval` stamped it, is sent by another service, and again by `approval` | `deployer` | Its sender is not its signer; its nonce key is spent |
| 7 | A person approves an image that no build produced | `deployer` | It deploys to production only a commit and digest it staged itself from a verified build |

Rows 3b, 4, 6a and 6b are sent by a small attacker program
([services/cmd/attack](services/cmd/attack)) that is given what the row says was
stolen. The requests rows 4 and 6 need are handed out by a demo-only listener,
which a service has only when it is started with `-demo-listen`.

By hand, from this folder, after `./run req-to-deploy` or `./run test` has built
the Java tools and installed the packages:

```bash
npm test                                  # the MCP side: servers, scenes 1 and 2, the approver's view
(cd services && PAZTPORT_JAVA=/path/to/java go test -race ./...)   # the services and scenes 3 to 6
PAZTPORT_JAVA=/path/to/java npm run demo  # the whole run
```

Without `PAZTPORT_JAVA`, the one Go test that runs on the Java tools' material
uses `java` on the path, and is skipped when that cannot run them.

## Limits

What the demo does not stop.

- **A compromised agent runtime.** The labels reach the servers in the agent's own
  stamp. A harness that holds the agent's keys can leave one out. Each server
  also counts what it served itself in the session, but `jira`, `confluence` and
  `repo` are separate servers, so `repo` does not see what `confluence` served.
  The same holds for the approver's view: it shows what the harness recorded.
- **A credential held in two places.** `repo` is a gate only because the agent has
  no token of its own for the code host. A tool that holds one is not stopped by
  rows 1 and 2.
- **An approver who does not read.** The view names the outside content; a person
  can approve all the same. The demo approves with it shown.
- **A compromised `approval` service.** It is an origin: it can state any facts
  and start any deploy its route allows. In the demo its endpoints are not
  authenticated either, so anyone who can reach it can open a check and approve
  it. A real one would know the pipeline by its identity and the person by their
  sign-in.
- **The inside of the hosted pipeline.** What a stage does after its check has
  passed is not attested, and whoever administers the environment can remove the
  check. The deployer does not depend on the check having run: it deploys only
  what `approval` signed for.
- **What "staged" proves.** Row 7's rule says the deployer once staged that commit
  and digest from a verified build. It does not say the image was tested, or is
  still what runs on staging. The deployer keeps the rule's memory, and its
  nonce cache, in the process: a restart forgets them, and two replicas would not
  share them.
- **A stolen `ci` credential on staging.** Row 4 closes production. With `ci`'s
  key, its certificate and a fresh chain from `webhook`, staging can still be
  given any image.
- **The certificate authority.** The mesh's authority signs any name, and the
  agent's certificate only lets its machine connect. What stops it is the keyring
  and the allowed origins. The listeners that GitHub and the pipeline call are
  plain HTTP on the local machine, since neither holds a certificate of the
  mesh.
- **Row 6a's order.** In the run, row 6a is sent after the approved deploy was
  delivered, so it shows that the sender is checked before the nonce. That a
  request sent first by another service spends nothing, and still deploys when
  its signer sends it, is shown by a test
  ([services/scenes_test.go](services/scenes_test.go)), not by the run.
- **Tools that read and write in one call.** A server decides a call before its
  tool runs, so `repo`'s write tools fetch nothing themselves
  ([Over MCP](../../poc-sdks/spec/influence.md#over-mcp)).

The link between the trees is a record that is verified after the fact. Carrying
the first tree's influence into the deploy's own chain, signed, is not built
([Where this could go](../../docs/directions.md)).

## Layout

| Folder | What it holds |
|---|---|
| `policies/` | the agent's routes, each MCP server's route, and the mesh's routes with the operation tables of `ci` and `deployer` |
| `mcp/src/` | a small server over a table of tools, and the `jira`, `confluence` and `repo` tools and fixtures |
| `agent/src/` | the scripted agent and the calls of the honest pass and of rows 1 and 2 |
| `services/` | one Go module: the four services, the attacker, and their tests |
| `demo/src/` | the script behind `./run req-to-deploy`, the hosted parts it plays, and the approver's view |
| `scripts/` | `setup-demo`: throwaway keys and policies for the agent's side, in `.demo/` (git-ignored) |
| `test/` | the TypeScript tests |
