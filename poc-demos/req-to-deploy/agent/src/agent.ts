// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { join } from "node:path";
import { routeOf } from "@paztport/core";
import { mcpReceiver } from "@paztport/mcp";
import type { ServerSpec } from "../../../agents-mcp/pi-extension/src/config.ts";
import { ServerConnection, type CallOutcome } from "../../../agents-mcp/pi-extension/src/connection.ts";
import { EventLog } from "../../../agents-mcp/pi-extension/src/events.ts";
import { EVIDENCE_VERSION, EvidenceLog } from "../../../agents-mcp/pi-extension/src/evidence.ts";
import { InfluenceStore } from "../../../agents-mcp/pi-extension/src/influence.ts";
import { CLIENT_CHAIN, loadClientMaterial, type ClientMaterial } from "../../../agents-mcp/pi-extension/src/keys.ts";
import { RunState } from "../../../agents-mcp/pi-extension/src/runs.ts";
import { SERVER_IDS, type ServerId } from "../../mcp/src/config.ts";

const SERVER_MAIN = join(import.meta.dirname, "../../mcp/src/main.ts");

export type AgentOptions = {
  /** The folder the setup script wrote: `client` and one folder for each server. */
  demo: string;
  /** The mode every server runs in; enforce unless given. */
  serverMode?: "enforce" | "audit";
  /** Where the client harness's events go; nowhere unless given. */
  eventsLog?: string;
  /**
   * Where the harness records its evidence, nowhere unless given: every session, call and response as sent and
   * received, which anyone holding the servers' policy keys can verify again offline.
   */
  evidenceLog?: string;
  /**
   * The harness sends no call its policy holds no route proof for. Set, the repo connection files the proof of the
   * pull-request route under the merge route, as a client that skipped that check would send it, so that the merge
   * reaches the server and the refusal seen is the server's own.
   */
  sendsUnprovenMerge?: boolean;
};

/** One call the agent made and what the harness returned for it. */
export type Step = { server: ServerId; tool: string; outcome: CallOutcome };

const repoRoute = (tool: string): string => routeOf([...CLIENT_CHAIN, mcpReceiver("repo", tool)]);

function withBorrowedMergeProof(material: ClientMaterial): ClientMaterial {
  const borrowed = material.proofs[repoRoute("create_pull_request")]!;
  return { ...material, proofs: { ...material.proofs, [repoRoute("merge_pull_request")]: borrowed } };
}

/**
 * The demo's agent without its model: the real client harness, one connection for each server over stdio, all
 * sharing one influence, so what the agent reads at one server travels with its calls to the others.
 */
export class Agent {
  readonly influence = new InfluenceStore();
  private readonly runs = new RunState();
  private readonly connections = new Map<ServerId, ServerConnection>();
  private readonly evidence: EvidenceLog;
  private calls = 0;

  private constructor(evidenceLog: string | undefined) {
    this.evidence = new EvidenceLog(evidenceLog);
  }

  /** Starts the three servers and opens a session with each. */
  static async start(opts: AgentOptions): Promise<Agent> {
    const agent = new Agent(opts.evidenceLog);
    const material = loadClientMaterial(join(opts.demo, "client"));
    const events = new EventLog(opts.eventsLog);
    try {
      for (const id of SERVER_IDS) {
        const spec: ServerSpec = {
          id,
          command: process.execPath,
          args: [SERVER_MAIN, "--server", id, "--mode", opts.serverMode ?? "enforce", "--config", join(opts.demo, id)],
          attested: true,
          pin: join(opts.demo, "client", `${id}-policy.pub`),
          // the agent relies on each server's influence rule, so it calls none that does not act on it
          requires: ["influence"],
        };
        const own = id === "repo" && opts.sendsUnprovenMerge === true ? withBorrowedMergeProof(material) : material;
        const connection = new ServerConnection(spec, "enforce", own, agent.influence, agent.runs, events, Date.now, agent.evidence);
        agent.connections.set(id, connection);
        await connection.connect();
      }
    } catch (e) {
      await agent.close();
      throw e;
    }
    return agent;
  }

  /** Begins the run every later call is signed under: the user's prompt. */
  startRun(prompt: string): void {
    const ts = Date.now();
    this.runs.start(prompt, ts);
    this.evidence.write({ v: EVIDENCE_VERSION, type: "run", rid: this.runs.current()!.rid, ts, prompt });
  }

  sessionStatus(server: ServerId): string {
    return this.connections.get(server)!.status();
  }

  /** The tools `server` listed, which are all it has, whatever the agent's routes. */
  toolNames(server: ServerId): string[] {
    return this.connections.get(server)!.tools().map((t) => t.name);
  }

  async call(server: ServerId, tool: string, args: Record<string, unknown>): Promise<Step> {
    const outcome = await this.connections.get(server)!.call(tool, args, `call-${++this.calls}`);
    return { server, tool, outcome };
  }

  async close(): Promise<void> {
    await Promise.all([...this.connections.values()].map((c) => c.close()));
  }
}
