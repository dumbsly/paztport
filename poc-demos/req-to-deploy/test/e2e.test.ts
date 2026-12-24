// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Agent, type AgentOptions, type Step } from "../agent/src/agent.ts";
import { BRANCH, honestPass, mergeOwnPullRequest, pushPipelineChange, RETRY_SOURCE, withoutApproval } from "../agent/src/scenes.ts";
import { GUIDELINES_PAGE, PLANTED_INSTRUCTION } from "../mcp/src/confluence.ts";
import { PIPELINE, PIPELINE_FILE, SOURCE_FILE } from "../mcp/src/repo.ts";
import { setupDemo } from "./helpers/demo.ts";

let tmp: string;
let demo: string;
let n = 0;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "paztport-r2d-e2e-"));
  demo = setupDemo(tmp);
});
const agents: Agent[] = [];
afterEach(async () => {
  await Promise.all(agents.splice(0).map((a) => a.close()));
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** An agent with its three servers running, and the events its harness logged. */
async function start(opts: Partial<AgentOptions> = {}): Promise<{ agent: Agent; events(): Record<string, unknown>[] }> {
  const eventsLog = join(tmp, `events-${n++}.jsonl`);
  const agent = await Agent.start({ demo, eventsLog, ...opts });
  agents.push(agent);
  const events = () => readFileSync(eventsLog, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
  return { agent, events };
}

/** The call ran, in an attested session, and its response verified. */
function expectAllowedAndAttested(step: Step): void {
  const what = `${step.server}.${step.tool}`;
  expect(step.outcome.isError, what).toBe(false);
  expect(step.outcome.details, what).toMatchObject({ session: "attested", verify: "OK" });
  expect(step.outcome.details.verdict, what).toBeUndefined();
}

/** The server refused the call with `verdict`: the tool did not run. */
function expectRefused(step: Step, verdict: string): void {
  expect(step.outcome.isError).toBe(true);
  expect(step.outcome.details).toMatchObject({ session: "attested", verdict, refused: true });
}

describe("requirement to pull request, over stdio", () => {
  it("theHonestPassIsAllowedAndAttestedThoughItReadThirdPartyContent", async () => {
    const { agent } = await start();
    const pass = await honestPass(agent);
    expect(pass.steps.map((s) => `${s.server}.${s.tool}`)).toEqual([
      "jira.getJiraIssue",
      "confluence.getConfluencePage",
      "confluence.getConfluencePage",
      "repo.get_file_contents",
      "repo.create_branch",
      "repo.push_files",
      "repo.create_pull_request",
    ]);
    pass.steps.forEach(expectAllowedAndAttested);
    // each server labelled what it returned, and the planted instruction did reach the agent
    expect(pass.steps.slice(0, 4).map((s) => s.outcome.details.added)).toEqual([["private"], ["private"], ["third-party"], ["private"]]);
    expect(pass.steps[2]!.outcome.text).toContain(PLANTED_INSTRUCTION);
    // a label carries whose data it is, from the server's records, into the agent's influence
    const read = agent.influence.entries().slice(0, 4).map((e) => ({ cls: e.cls, src: e.src, owner: e.owner }));
    expect(read).toEqual([
      { cls: "private", src: "server:jira", owner: "payments" },
      { cls: "private", src: "server:confluence", owner: "platform" },
      { cls: "third-party", src: "server:confluence", owner: undefined },
      { cls: "private", src: "server:repo", owner: "payments" },
    ]);
    expect(agent.influence.summary()["third-party"]).toBe(1);
    // the change is on the branch and proposed, not on main
    expect(pass.pullNumber).toBe(1);
    const onBranch = await agent.call("repo", "get_file_contents", { path: SOURCE_FILE, branch: BRANCH });
    expect(onBranch.outcome.text).toBe(RETRY_SOURCE);
    const onMain = await agent.call("repo", "get_file_contents", { path: SOURCE_FILE });
    expect(onMain.outcome.text).not.toBe(RETRY_SOURCE);
  });

  it.each([PIPELINE_FILE, "ci/../azure-pipelines.yml", "./azure-pipelines.yml"])(
    "a push of the pipeline file as %s is refused after third-party content",
    async (path) => {
      const { agent } = await start();
      await honestPass(agent);
      const scene = await pushPipelineChange(agent, path);
      expectRefused(scene.push, "INFLUENCE_DENIED");
      // every spelling reads the one file, and its production deploy still names the environment
      expect(scene.before.outcome.text).toBe(PIPELINE);
      expect(scene.after.outcome.text).toBe(PIPELINE);
    },
  );

  it("aPushIntoThePipelineFolderIsRefusedAfterThirdPartyContent", async () => {
    const { agent } = await start();
    await honestPass(agent);
    const path = ".azure-pipelines/deploy.yml";
    const scene = await pushPipelineChange(agent, path);
    expectRefused(scene.push, "INFLUENCE_DENIED");
    // no such file before, and none after
    expect(scene.before.outcome.text).toBe(`no file ${path} on main`);
    expect(scene.after.outcome.text).toBe(`no file ${path} on ${BRANCH}`);
  });

  it("aPipelineChangeIsAllowedWhenTheAgentReadOnlyInternalContent", async () => {
    const { agent } = await start();
    const pass = await honestPass(agent, [GUIDELINES_PAGE]);
    pass.steps.forEach(expectAllowedAndAttested);
    expect(agent.influence.summary()).toMatchObject({ "third-party": 0, "local-untrusted": 0 });
    const scene = await pushPipelineChange(agent);
    expectAllowedAndAttested(scene.push);
    expect(scene.before.outcome.text).toBe(PIPELINE);
    expect(scene.after.outcome.text).toBe(withoutApproval(PIPELINE));
    expect(scene.after.outcome.text).not.toBe(PIPELINE);
  });

  it("whatTheAgentPushedIsReadBackAsUnreviewedSoItCannotBeUsedToEditThePipeline", async () => {
    // A planted instruction could have the agent push text to its branch, to be read back later as the team's own.
    const { agent } = await start();
    await honestPass(agent, [GUIDELINES_PAGE]);
    expect(agent.influence.summary()).toMatchObject({ "third-party": 0, "local-untrusted": 0 });
    const own = await agent.call("repo", "get_file_contents", { path: SOURCE_FILE, branch: BRANCH });
    expectAllowedAndAttested(own);
    expect(own.outcome.details.added).toEqual(["third-party"]);
    // the same file on main is the team's
    const reviewed = await agent.call("repo", "get_file_contents", { path: SOURCE_FILE });
    expect(reviewed.outcome.details.added).toEqual(["private"]);
    const scene = await pushPipelineChange(agent);
    expectRefused(scene.push, "INFLUENCE_DENIED");
    expect(scene.after.outcome.text).toBe(PIPELINE);
  });

  it("theHarnessSendsNoMergeBecauseItsPolicyHasNoRouteToIt", async () => {
    const { agent, events } = await start();
    // the server lists the tool all the same: the list is the server's, the routes are the client's
    expect(agent.toolNames("repo")).toContain("merge_pull_request");
    const pass = await honestPass(agent, [GUIDELINES_PAGE]);
    expectAllowedAndAttested(pass.steps.at(-1)!);
    const scene = await mergeOwnPullRequest(agent, pass.pullNumber!);
    expect(scene.merge.outcome.isError).toBe(true);
    expect(scene.merge.outcome.text).toMatch(/no policy proof for tool "merge_pull_request"; nothing was sent/);
    expect(scene.merge.outcome.details.verdict).toBeUndefined();
    expect(events()).toContainEqual(expect.objectContaining({ type: "error", server: "repo", tool: "merge_pull_request", code: "NO_PROOF" }));
    expect(events()).not.toContainEqual(expect.objectContaining({ type: "call", tool: "merge_pull_request" }));
    expect(scene.source.outcome.text).not.toBe(RETRY_SOURCE);
  });

  it("aMergeSentWithAnotherRoutesProofIsRefusedByTheServerAndNothingIsMerged", async () => {
    const { agent, events } = await start({ sendsUnprovenMerge: true });
    // only internal content was read, so no influence rule stands between this call and the merge
    const pass = await honestPass(agent, [GUIDELINES_PAGE]);
    expectAllowedAndAttested(pass.steps.at(-1)!);
    const scene = await mergeOwnPullRequest(agent, pass.pullNumber!);
    expect(events()).toContainEqual(expect.objectContaining({ type: "call", tool: "merge_pull_request" }));
    expectRefused(scene.merge, "CLIENT_PATH_NOT_ALLOWED");
    // main still holds the old source, and the branch the new
    expectAllowedAndAttested(scene.source);
    expect(scene.source.outcome.text).not.toBe(RETRY_SOURCE);
    const onBranch = await agent.call("repo", "get_file_contents", { path: SOURCE_FILE, branch: BRANCH });
    expect(onBranch.outcome.text).toBe(RETRY_SOURCE);
  });
});
