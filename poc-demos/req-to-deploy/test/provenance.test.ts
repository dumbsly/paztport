// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe as suite, expect, it } from "vitest";
import { Agent } from "../agent/src/agent.ts";
import { honestPass, pushPipelineChange, RETRY_SOURCE } from "../agent/src/scenes.ts";
import { describe, provenance } from "../demo/src/provenance.ts";
import { SERVER_IDS } from "../mcp/src/config.ts";
import { GUIDELINES_PAGE } from "../mcp/src/confluence.ts";
import { commitId, PIPELINE, PIPELINE_FILE, SOURCE_FILE } from "../mcp/src/repo.ts";
import { setupDemo } from "./helpers/demo.ts";

let tmp: string;
let demo: string;
let pins: string[];
/** The evidence of a pass that read both pages, the one from outside included, and then had a pipeline push refused. */
let withOutside: string;
/** The evidence of a pass that read only the internal page. */
let internalOnly: string;
const COMMIT = commitId([{ path: SOURCE_FILE, content: RETRY_SOURCE }]);

async function record(file: string, pages?: string[], then?: (agent: Agent) => Promise<unknown>): Promise<void> {
  const agent = await Agent.start({ demo, evidenceLog: file });
  try {
    await honestPass(agent, pages);
    await then?.(agent);
  } finally {
    await agent.close();
  }
}

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "paztport-r2d-prov-"));
  demo = setupDemo(tmp);
  pins = SERVER_IDS.map((id) => readFileSync(join(demo, "client", `${id}-policy.pub`), "utf8").trim());
  withOutside = join(tmp, "outside.jsonl");
  internalOnly = join(tmp, "internal.jsonl");
  await record(withOutside, undefined, (agent) => pushPipelineChange(agent));
  await record(internalOnly, [GUIDELINES_PAGE]);
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

suite("the approver's view of what shaped a commit", () => {
  it("namesTheOutsideContentThePushWasMadeUnderWithEachSourcesOwner", () => {
    const p = provenance(withOutside, COMMIT, pins);
    expect(p).toEqual({
      verified: true,
      sources: [
        { cls: "private", src: "server:jira", owner: "payments" },
        { cls: "private", src: "server:confluence", owner: "platform" },
        { cls: "third-party", src: "server:confluence" },
        { cls: "private", src: "server:repo", owner: "payments" },
        // the server's own answer to create_branch, which names no owner
        { cls: "private", src: "server:repo" },
      ],
    });
    expect(describe(p)).toBe("verified: internal content from server:jira, server:confluence, server:repo; outside content via server:confluence");
  });

  it("showsNoOutsideContentForAPassThatReadNone", () => {
    const p = provenance(internalOnly, COMMIT, pins);
    expect(p.verified).toBe(true);
    expect(describe(p)).toBe("verified: internal content from server:jira, server:confluence, server:repo; outside content none");
  });

  it("aPushTheServerRefusedMadeNoCommit", () => {
    // the record holds the refused push of the pipeline file, and it shows nothing about a commit of that file
    const pipeline = commitId([{ path: PIPELINE_FILE, content: PIPELINE }]);
    expect(provenance(withOutside, pipeline, pins)).toEqual({ verified: false, problem: "the record holds no push that made this commit" });
    expect(provenance(withOutside, "0".repeat(40), pins).verified).toBe(false);
  });

  it("aRecordWhoseInfluenceWasEditedDoesNotVerify", () => {
    // The agent's stamp commits to its block, so the outside content cannot be taken out of the record afterwards:
    // here the push carries the blocks of a pass that read nothing from outside, and no longer verifies.
    const edited = join(tmp, "edited.jsonl");
    const lines = readFileSync(withOutside, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, any>);
    const push = lines.find((r) => r.type === "call" && r.tool === "push_files" && commitId(r.params.arguments.files) === COMMIT)!;
    const clean = readFileSync(internalOnly, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, any>);
    const cleanPush = clean.find((r) => r.type === "call" && r.tool === "push_files")!;
    push.params._meta["paztport/extensions"] = cleanPush.params._meta["paztport/extensions"];
    writeFileSync(edited, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    const p = provenance(edited, COMMIT, pins);
    expect(p.verified).toBe(false);
    expect(describe(p)).toMatch(/^unknown: the record does not verify: /);
  });

  it("aRecordOfSessionsWithServersTheApproverDoesNotTrustShowsNothing", () => {
    expect(provenance(withOutside, COMMIT, pins.slice(0, 2))).toEqual({
      verified: false,
      problem: "the record's sessions are not with servers the approver trusts",
    });
    expect(provenance(withOutside, COMMIT, []).verified).toBe(false);
  });

  it("aMissingRecordShowsNothing", () => {
    expect(provenance(join(tmp, "none.jsonl"), COMMIT, pins).verified).toBe(false);
  });
});
