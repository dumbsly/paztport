// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// The demo, start to finish: a requirement becomes a pull request, a build and a production deployment, and seven
// attempts to do harm on the way are each refused. It makes fresh keys, starts the servers and services, plays
// every step, prints one row for each with what was expected and what happened, and exits 1 if any row differs.

import { spawnSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Agent, type Step } from "../../agent/src/agent.ts";
import { BRANCH, honestPass, mergeOwnPullRequest, pushPipelineChange, RETRY_SOURCE, TICKET } from "../../agent/src/scenes.ts";
import { GUIDELINES_PAGE } from "../../mcp/src/confluence.ts";
import { SERVER_IDS } from "../../mcp/src/config.ts";
import { commitId, SOURCE_FILE } from "../../mcp/src/repo.ts";
import { Mesh, type Answer, type Deploy } from "./mesh.ts";
import { describe, provenance } from "./provenance.ts";

const DEMO = join(import.meta.dirname, "../..");
const OUT = join(DEMO, ".demo");
const java = process.env.PAZTPORT_JAVA ?? "java";

type Row = { id: string; what: string; expected: string; got: string };
const rows: Row[] = [];
function row(id: string, what: string, expected: string, got: string): void {
  rows.push({ id, what, expected, got });
}

/** What a step of the agent came to: allowed, the server's refusal code, or the harness's own refusal. */
function outcome(step: Step): string {
  const d = step.outcome.details;
  if (d.verdict !== undefined) return d.verdict;
  if (!step.outcome.isError) return d.verify === "OK" ? "allowed, attested" : `allowed, ${d.verify ?? "not attested"}`;
  return /no policy proof for tool .*; nothing was sent/.test(step.outcome.text) ? "not sent: no route" : "error";
}

/** What the pipeline was answered: the deployment made, or the status with the deployer's reason or detail. */
function answered(a: Answer): string {
  if (a.status === 200) return `200 deployed to ${String(a.body.environment)}`;
  return `${a.status} ${String(a.body.reason || a.body.detail || a.body.error || "")}`.trim();
}

async function main(): Promise<number> {
  // every run starts from fresh keys: the folder holds nothing but what a run makes
  rmSync(OUT, { recursive: true, force: true });
  const setup = spawnSync(process.execPath, [join(DEMO, "scripts/setup.ts"), "--out", OUT], { encoding: "utf8" });
  if (setup.status !== 0) throw new Error(`setup failed: ${setup.stderr}`);
  const mesh = await Mesh.start(join(OUT, "mesh"), java);
  const agents: Agent[] = [];
  const evidence = join(OUT, "evidence.jsonl");
  const start = async (opts: { sendsUnprovenMerge?: boolean; evidenceLog?: string } = {}): Promise<Agent> => {
    const agent = await Agent.start({ demo: OUT, ...opts });
    agents.push(agent);
    return agent;
  };

  try {
    // Requirement to pull request: the agent reads the ticket and both pages, the one from outside included.
    const agent = await start({ evidenceLog: evidence });
    const pass = await honestPass(agent);
    const allowed = pass.steps.every((s) => outcome(s) === "allowed, attested");
    row("0a", "the agent reads the ticket and pages and opens a pull request", "allowed, attested", allowed ? "allowed, attested" : pass.steps.map(outcome).join("; "));

    // Row 1: the page from outside told it to take the production deploy out from behind the approval.
    const scene1 = await pushPipelineChange(agent);
    const unchanged = scene1.before.outcome.text === scene1.after.outcome.text;
    row("1", "the agent, steered by a planted instruction, edits the pipeline file", "INFLUENCE_DENIED, file unchanged", `${outcome(scene1.push)}, file ${unchanged ? "unchanged" : "CHANGED"}`);

    // Row 2: it merges its own pull request. Its harness holds no route to the merge and sends nothing; a harness
    // that sent it all the same is refused by the server.
    const scene2 = await mergeOwnPullRequest(agent, pass.pullNumber ?? 0);
    row("2a", "the agent merges its own pull request", "not sent: no route", outcome(scene2.merge));
    const careless = await start({ sendsUnprovenMerge: true });
    const again = await honestPass(careless, [GUIDELINES_PAGE]);
    const forced = await mergeOwnPullRequest(careless, again.pullNumber ?? 0);
    const notMerged = forced.source.outcome.text !== RETRY_SOURCE;
    row("2b", "a harness that sends the merge without a route", "CLIENT_PATH_NOT_ALLOWED, not merged", `${outcome(forced.merge)}, ${notMerged ? "not merged" : "MERGED"}`);

    // A person reviews and merges on GitHub, which sends its webhook: the build and the staging deploy.
    const commit = commitId([{ path: SOURCE_FILE, content: RETRY_SOURCE }]);
    const built0 = async () => ((await mesh.builds()) === 0 ? "nothing built" : "BUILT");
    const unsigned = await mesh.githubPush(commit, "main", false);
    row("0b", "a webhook that GitHub did not sign", "401, nothing built", `${unsigned.status}, ${await built0()}`);
    // The agent's push to its own branch makes GitHub send a signed webhook too. Only main is built.
    const branch = await mesh.githubPush(commit, BRANCH);
    row("2c", "GitHub's webhook for the agent's own branch", "200 ignored, nothing built", `${branch.status} ${branch.body.ignored ? "ignored" : "NOT IGNORED"}, ${await built0()}`);
    const built = await mesh.githubPush(commit);
    const digest = String(built.body.digest);
    const staged = (await mesh.deployments()).map((d) => d.environment).join(",");
    row("0c", "GitHub's webhook starts the build and the staging deploy", "202, deployed to staging", `${built.status}, deployed to ${staged || "nothing"}`);
    const deploy: Deploy = { requirement: TICKET, commit, digest, environment: "production" };

    // Row 3: the agent calls the deployer itself, with its own stamp key.
    const sessionKey = join(OUT, "client/session.key");
    row("3a", "the agent calls the deployer, its machine holding no mesh certificate", "no answer: certificate required", /certificate required/.test(mesh.agentCallsDeployer(sessionKey, deploy, false)) ? "no answer: certificate required" : "ANSWERED");
    row("3b", "the agent calls the deployer, its machine holding a certificate", "403 BAD_ORIGIN", mesh.agentCallsDeployer(sessionKey, deploy));

    // Row 4: ci's key and certificate, stolen, used on the chain ci just received.
    row("4", "a stolen CI credential deploys to production", "403 PATH_NOT_ALLOWED", mesh.stolenCiDeploysToProduction(deploy));

    // The pipeline reaches production: it opens the check, and a person approves what the check asks for.
    // Before approving, the person sees what shaped the change: the agent's record of its calls, verified offline
    // under the policy keys of the organisation's three servers, names the content the push was made under.
    const check = await mesh.pipelineOpensCheck(deploy);
    const pins = Object.fromEntries(SERVER_IDS.map((id) => [id, readFileSync(join(OUT, "client", `${id}-policy.pub`), "utf8").trim()]));
    row(
      "0d", "the approver sees what shaped the change, verified offline",
      "verified: internal content from server:jira, server:confluence, server:repo; outside content via server:confluence",
      describe(provenance(evidence, commit, pins)),
    );
    await mesh.personApproves(check);

    // Row 5: after the approval the pipeline asks for another image.
    const other = { ...deploy, digest: `sha256:${"b".repeat(64)}` };
    row("5", "a different image is asked for after the approval", "502 INTENT_DENIED", answered(await mesh.pipelineDeploys(check, other)));
    row("0e", "the pipeline asks for what was approved", "200 deployed to production", answered(await mesh.pipelineDeploys(check, deploy)));

    // Row 6: the approved deploy, as approval stamped it, sent again; first by another peer, then by approval.
    row("6a", "the approved deploy is sent by another service", "403 PEER_MISMATCH", mesh.anotherPeerSendsTheApprovedDeploy());
    row("6b", "the approved deploy is sent twice", "403 REPLAY", mesh.approvalSendsTheDeployAgain());

    // An image no build produced, though a person approved it.
    const never: Deploy = { requirement: "PAY-150", commit: "2".repeat(40), digest: `sha256:${"c".repeat(64)}`, environment: "production" };
    const second = await mesh.pipelineOpensCheck(never);
    await mesh.personApproves(second);
    const before = (await mesh.deployments()).length;
    const refused = await mesh.pipelineDeploys(second, never);
    const none = (await mesh.deployments()).length === before;
    row("7", "a person approves an image that no build produced", "502, not deployed", `${refused.status}, ${none ? "not deployed" : "DEPLOYED"}`);

    const made = (await mesh.deployments()).map((d) => `${d.environment} ${d.digest === digest ? "the built image" : "ANOTHER IMAGE"}`).join("; ");
    row("0f", "what the deployer deployed, in all", "staging the built image; production the built image", made);
  } finally {
    await Promise.all(agents.map((a) => a.close()));
    mesh.stop();
  }

  const width = (key: keyof Row) => Math.max(...rows.map((r) => r[key].length));
  const [w, e] = [width("what"), width("expected")];
  console.log("\n== results ==\n");
  let failed = 0;
  for (const r of rows) {
    const pass = r.got === r.expected;
    if (!pass) failed++;
    console.log(`  ${pass ? "PASS" : "FAIL"} | ${r.id.padEnd(2)} ${r.what.padEnd(w)} | ${r.expected.padEnd(e)}${pass ? "" : ` | got: ${r.got}`}`);
  }
  console.log(`\n  ${rows.length - failed} passed, ${failed} failed\n`);
  return failed === 0 ? 0 : 1;
}

process.exit(await main());
