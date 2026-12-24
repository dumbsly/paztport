// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildPolicy, DEFAULT_DEPTH, generateKeyPair, requireValidNode } from "@paztport/core";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const POLICIES = join(import.meta.dirname, "../policies");
const routesOf = (file: string): string[][] => (parse(readFileSync(join(POLICIES, file), "utf8")) as { paths: string[][] }).paths;
const joined = (routes: string[][]): string[] => routes.map((r) => r.join("/"));
type Operations = { service: string; v: number; operations: { name: string; method: string; template: string }[] };
const operationsOf = (file: string): Operations => JSON.parse(readFileSync(join(POLICIES, file), "utf8")) as Operations;

const AGENT = routesOf("agent/client.paths.yaml");
const MESH = routesOf("mesh/paths.yaml");
const SERVERS = ["jira", "confluence", "repo"];

describe("the agent's policy", () => {
  it("listsExactlyTheSixCallsTheAgentMakes", () => {
    expect(joined(AGENT)).toEqual([
      "session/pi/mcp:jira.getJiraIssue",
      "session/pi/mcp:confluence.getConfluencePage",
      "session/pi/mcp:repo.get_file_contents",
      "session/pi/mcp:repo.create_branch",
      "session/pi/mcp:repo.push_files",
      "session/pi/mcp:repo.create_pull_request",
    ]);
  });
  it("namesNoMergeAndNothingOutsideTheThreeServers", () => {
    for (const route of AGENT) {
      const tool = route.at(-1)!;
      expect(tool).toMatch(/^mcp:(jira|confluence|repo)\.[A-Za-z_]+$/);
      expect(tool).not.toMatch(/merge/i);
    }
  });
  it("buildsWithAProofOfEveryRouteForPi", () => {
    const { bundles } = buildPolicy(AGENT, DEFAULT_DEPTH, generateKeyPair().privateKey, Date.now() + 60_000);
    // pi signs every call, so its bundle proves every route
    expect(Object.keys(bundles.pi!.proofs).sort()).toEqual(joined(AGENT).sort());
  });
});

describe("each MCP server's policy", () => {
  it.each(SERVERS)("%s has the one route from its entry to its tools", (server) => {
    const routes = routesOf(`agent/${server}.paths.yaml`);
    expect(routes).toEqual([["mcp-entry", `${server}-tools`]]);
    buildPolicy(routes, DEFAULT_DEPTH, generateKeyPair().privateKey, Date.now() + 60_000);
  });
});

describe("the mesh's policy", () => {
  it("listsTheBuildItsStagingDeployAndTheApprovedProductionDeploy", () => {
    expect(joined(MESH)).toEqual([
      "webhook/ci#build",
      "webhook/ci#build/deployer#deployStaging",
      "approval/deployer#deployProd",
    ]);
    for (const node of MESH.flat()) requireValidNode(node);
  });
  it("reachesTheProductionDeployFromApprovalAlone", () => {
    const toProd = MESH.filter((r) => r.includes("deployer#deployProd"));
    expect(toProd).toEqual([["approval", "deployer#deployProd"]]);
  });
  it("startsOnlyAtTheTwoReceiversOfHostedCalls", () => {
    expect([...new Set(MESH.map((r) => r[0]))].sort()).toEqual(["approval", "webhook"]);
  });
  it("sharesNoServiceWithTheAgentsPolicy", () => {
    const service = (node: string) => node.split("#")[0]!;
    const mesh = new Set(MESH.flat().map(service));
    for (const node of AGENT.flat()) expect(mesh.has(service(node))).toBe(false);
  });
  it.each(["ci", "deployer"])("%s's operation table names exactly the operations the routes use", (svc) => {
    const table = operationsOf(`mesh/ops-${svc}.json`);
    expect(table).toMatchObject({ service: svc, v: 1 });
    const used = new Set(MESH.flat().filter((n) => n.startsWith(`${svc}#`)).map((n) => n.slice(svc.length + 1)));
    expect(table.operations.map((o) => o.name).sort()).toEqual([...used].sort());
    // one operation per method and template, so a request names one operation
    const keys = table.operations.map((o) => `${o.method} ${o.template}`);
    expect(new Set(keys).size).toBe(keys.length);
  });
});
