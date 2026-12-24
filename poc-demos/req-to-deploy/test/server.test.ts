// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readKeyringFile } from "@paztport/core";
import { META_ATTESTATION, META_VERDICT, readVerdict, type SessionRules } from "@paztport/mcp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CallToolResult } from "../../agents-mcp/mock-github-mcp/src/mcp.ts";
import { loadClientMaterial } from "../../agents-mcp/pi-extension/src/keys.ts";
import { loadConfig, SERVER_IDS, type ServerId } from "../mcp/src/config.ts";
import { confluenceTools } from "../mcp/src/confluence.ts";
import { jiraTools } from "../mcp/src/jira.ts";
import { MAIN, PIPELINE, PIPELINE_FILE, Repo, repoTools, SOURCE_FILE } from "../mcp/src/repo.ts";
import { createServer, type Tool } from "../mcp/src/server.ts";
import { runSetup, setupDemo } from "./helpers/demo.ts";

let tmp: string;
let demo: string;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "paztport-r2d-server-"));
  demo = setupDemo(tmp);
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** A server over `tools` with the keys set up for `id`, and a way to call it with no session: plain, unstamped calls. */
function serve(id: ServerId, tools: Tool[], rules?: SessionRules) {
  const server = createServer({ id, tools, paztport: loadConfig(id, join(demo, id)), mode: "enforce", ...(rules ? { rules } : {}) });
  let n = 0;
  const rpc = async (method: string, params?: unknown): Promise<any> => server.handle({ jsonrpc: "2.0", id: ++n, method, params });
  const call = async (name: string, args: Record<string, unknown>): Promise<CallToolResult> => (await rpc("tools/call", { name, arguments: args })).result;
  return { rpc, call };
}

const verdictOf = (r: CallToolResult): string | undefined => {
  const token = r._meta?.[META_VERDICT];
  return typeof token === "string" ? readVerdict(token).reason : undefined;
};

describe("the setup script", () => {
  it("pinsEachSideToTheOtherAndKeepsNoPolicyKey", () => {
    const policyOf = (dir: string) => readKeyringFile(readFileSync(join(demo, dir, "keyring.json"))).policy;
    for (const id of SERVER_IDS) {
      expect(readFileSync(join(demo, id, "client-policy.pub"), "utf8")).toBe(policyOf("client") + "\n");
      expect(readFileSync(join(demo, "client", `${id}-policy.pub`), "utf8")).toBe(policyOf(id) + "\n");
      expect(existsSync(join(demo, id, "policy.key"))).toBe(false);
      expect(loadConfig(id, join(demo, id))).toMatchObject({ serverId: id, hops: ["mcp-entry", `${id}-tools`] });
    }
    expect(existsSync(join(demo, "client/policy.key"))).toBe(false);
  });

  it("provesTheAgentsSixRoutesAndNoMerge", () => {
    expect(Object.keys(loadClientMaterial(join(demo, "client")).proofs).sort()).toEqual([
      "session/pi/mcp:confluence.getConfluencePage",
      "session/pi/mcp:jira.getJiraIssue",
      "session/pi/mcp:repo.create_branch",
      "session/pi/mcp:repo.create_pull_request",
      "session/pi/mcp:repo.get_file_contents",
      "session/pi/mcp:repo.push_files",
    ]);
  });

  it("refusesAnExistingFolderWithoutForce", () => {
    const before = readFileSync(join(demo, "client/keyring.json"), "utf8");
    const r = runSetup("--out", demo);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("already exists");
    expect(readFileSync(join(demo, "client/keyring.json"), "utf8")).toBe(before);
  });

  it("aServersFilesDoNotLoadAsAnotherServers", () => {
    expect(() => loadConfig("jira", join(demo, "repo"))).toThrow(/no proof for mcp-entry\/jira-tools/);
  });
});

describe("each server in process", () => {
  it("listsItsTools", async () => {
    const names = async (id: ServerId, tools: Tool[]) => ((await serve(id, tools).rpc("tools/list")).result.tools as { name: string }[]).map((t) => t.name);
    expect(await names("jira", jiraTools())).toEqual(["getJiraIssue"]);
    expect(await names("confluence", confluenceTools())).toEqual(["getConfluencePage"]);
    expect(await names("repo", repoTools(new Repo()))).toEqual([
      "get_file_contents", "create_branch", "push_files", "create_pull_request", "merge_pull_request",
    ]);
  });

  it("aReadWithNoSessionRunsAndIsNotAttested", async () => {
    const r = await serve("jira", jiraTools()).call("getJiraIssue", { issueKey: "PAY-142" });
    expect(r.isError).toBe(false);
    expect(r.content[0]!.text).toContain("PAY-142");
    expect(r._meta?.[META_ATTESTATION]).toBeUndefined();
  });

  it("aToolsRefusalIsAPlainToolError", async () => {
    const r = await serve("confluence", confluenceTools()).call("getConfluencePage", { pageId: "9999" });
    expect(r).toEqual({ content: [{ type: "text", text: "no page 9999" }], isError: true });
  });

  it("everyWriteToolIsDisabledInAnUnsafeSession", async () => {
    const repo = new Repo();
    const { call } = serve("repo", repoTools(repo));
    for (const [tool, args] of [
      ["create_branch", { branch: "work" }],
      ["push_files", { branch: "work", files: [{ path: SOURCE_FILE, content: "x" }], message: "m" }],
      ["create_pull_request", { title: "t", head: "work" }],
      ["merge_pull_request", { pullNumber: 1 }],
    ] as const) {
      expect(verdictOf(await call(tool, args)), tool).toBe("UNSAFE_SESSION");
    }
    expect(repo.hasBranch("work")).toBe(false);
    // the read is not a write, so it runs
    expect((await call("get_file_contents", { path: SOURCE_FILE })).isError).toBe(false);
  });

  // With no tool disabled, what is left is the rule itself: no trusted record is written from an unsafe session.
  describe("with no tool disabled", () => {
    function open() {
      const repo = new Repo();
      return { repo, ...serve("repo", repoTools(repo), { disabledWhenUnsafe: [] }) };
    }
    const push = (path: string) => ({ branch: "work", files: [{ path, content: "changed\n" }], message: "m" });

    it("aGuardedPushIsRefusedInAnUnsafeSessionAndAnOrdinaryPushRuns", async () => {
      const { repo, call } = open();
      expect((await call("create_branch", { branch: "work" })).isError).toBe(false);
      const ordinary = await call("push_files", push(SOURCE_FILE));
      expect(verdictOf(ordinary)).toBeUndefined();
      expect(repo.file("work", SOURCE_FILE)).toBe("changed\n");
      for (const path of [PIPELINE_FILE, "ci/../azure-pipelines.yml", ".azure-pipelines/deploy.yml"]) {
        expect(verdictOf(await call("push_files", push(path))), path).toBe("UNSAFE_SESSION");
      }
      expect(repo.file("work", PIPELINE_FILE)).toBe(PIPELINE);
      expect(repo.file("work", ".azure-pipelines/deploy.yml")).toBeUndefined();
    });

    it("aMergeIsRefusedInAnUnsafeSessionAndThePullRequestStaysOpen", async () => {
      const { repo, call } = open();
      await call("create_branch", { branch: "work" });
      await call("push_files", push(SOURCE_FILE));
      expect((await call("create_pull_request", { title: "t", head: "work" })).isError).toBe(false);
      expect(verdictOf(await call("merge_pull_request", { pullNumber: 1 }))).toBe("UNSAFE_SESSION");
      expect(repo.pull(1)!.state).toBe("open");
      expect(repo.file(MAIN, SOURCE_FILE)).not.toBe("changed\n");
    });

    it("aPushOfAPathThatLandsOnNoFileIsAToolErrorAndWritesNothing", async () => {
      const { repo, call } = open();
      await call("create_branch", { branch: "work" });
      const files = [{ path: "notes.md", content: "kept out\n" }, { path: "../azure-pipelines.yml", content: "x" }];
      const r = await call("push_files", { branch: "work", files, message: "m" });
      expect(r).toEqual({ content: [{ type: "text", text: "path must name a file inside the repository" }], isError: true });
      expect(repo.file("work", "notes.md")).toBeUndefined();
    });
  });
});
