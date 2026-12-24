// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// The mesh side of the running demo: its keys and policy, the four services as local processes, and the three
// parts the demo plays itself because the real ones are hosted: GitHub sending a webhook, the pipeline asking
// for a deployment, and the person who approves it.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHmac, randomUUID } from "node:crypto";
import { closeSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const DEMO = join(import.meta.dirname, "../..");
const REPO = join(DEMO, "../..");
const TOOLS = join(REPO, "poc-sdks/java/tools");

/** Where each service listens. The mesh ports are mutual TLS; the public and demo ports are plain HTTP. */
const PORTS = { deployer: 18443, ci: 18444, webhook: 18080, approval: 18081, ciDemo: 18181, approvalDemo: 18182, deployerDemo: 18183 };
const at = (port: number): string => `127.0.0.1:${port}`;
const DEPLOYER = `https://${at(PORTS.deployer)}`;

export type Deploy = { requirement: string; commit: string; digest: string; environment: string };
export type Deployment = { environment: string; requirement?: string; commit: string; digest: string; receipt: string };
/** What a call over HTTP answered: its status and its body as JSON, {} where it had none. */
export type Answer = { status: number; body: Record<string, unknown> };

function must(what: string, command: string, args: string[], cwd?: string): void {
  const r = spawnSync(command, args, { encoding: "utf8", ...(cwd !== undefined ? { cwd } : {}) });
  if (r.status !== 0) throw new Error(`${what} failed: ${r.error?.message ?? r.stderr}`);
}

async function http(method: string, url: string, body?: string, headers: Record<string, string> = {}): Promise<Answer> {
  const res = await fetch(url, { method, headers, ...(body !== undefined ? { body } : {}) });
  const text = await res.text();
  let json: unknown = {};
  try {
    json = JSON.parse(text);
  } catch {
    // an answer with no JSON body has nothing to read
  }
  return { status: res.status, body: typeof json === "object" && json !== null ? (json as Record<string, unknown>) : {} };
}

/** The mesh, running. */
export class Mesh {
  private readonly processes: ChildProcess[] = [];
  private readonly keys: string;
  private readonly policy: string;
  private readonly attackBin: string;
  private readonly webhookSecret = "demo-webhook-secret";
  private readonly out: string;

  private constructor(out: string) {
    this.out = out;
    this.keys = join(out, "keys");
    this.policy = join(out, "policy");
    this.attackBin = join(out, "bin/attack");
  }

  /**
   * Makes the mesh's material in `out` with the Java tools, run by `java`, builds the services and starts them.
   * `agent` is a TLS identity with no stamp key in the mesh: the agent's machine can connect and nothing more.
   */
  static async start(out: string, java: string): Promise<Mesh> {
    const mesh = new Mesh(out);
    for (const dir of ["bin", "secrets", "logs"]) mkdirSync(join(out, dir), { recursive: true });
    must("keygen", java, ["-jar", join(TOOLS, "keygen/target/keygen.jar"), mesh.keys, "webhook", "ci", "approval", "deployer", "--tls-only", "agent", "--org", "demo"]);
    must("policy-tool", java, ["-jar", join(TOOLS, "policy-tool/target/policy-tool.jar"), join(DEMO, "policies/mesh/paths.yaml"), mesh.keys, mesh.policy]);
    writeFileSync(join(out, "secrets/webhook"), `${mesh.webhookSecret}\n`, { mode: 0o600 });
    writeFileSync(join(out, "secrets/deploy"), "demo-deploy-credential\n", { mode: 0o600 });
    for (const bin of ["service", "attack"]) must(`go build ${bin}`, "go", ["build", "-o", join(out, "bin", bin), `./cmd/${bin}`], join(DEMO, "services"));

    mesh.service("deployer", ["-listen", at(PORTS.deployer), "-demo-listen", at(PORTS.deployerDemo), "-deploy-credential", join(out, "secrets/deploy")]);
    mesh.service("ci", ["-listen", at(PORTS.ci), "-demo-listen", at(PORTS.ciDemo), "-deployer", DEPLOYER]);
    mesh.service("webhook", ["-listen", at(PORTS.webhook), "-ci", `https://${at(PORTS.ci)}`, "-webhook-secret", join(out, "secrets/webhook")]);
    mesh.service("approval", ["-listen", at(PORTS.approval), "-demo-listen", at(PORTS.approvalDemo), "-deployer", DEPLOYER]);
    try {
      await mesh.ready();
    } catch (e) {
      mesh.stop();
      throw e;
    }
    return mesh;
  }

  private service(name: string, args: string[]): void {
    const log = openSync(join(this.out, "logs", `${name}.log`), "w");
    const child = spawn(
      join(this.out, "bin/service"),
      ["-name", name, "-keys", this.keys, "-policy", this.policy, "-origins", "webhook,approval", ...args],
      { stdio: ["ignore", log, log] },
    );
    closeSync(log);
    this.processes.push(child);
  }

  /** Waits until every plain listener answers, or throws naming the logs after ten seconds. */
  private async ready(): Promise<void> {
    const ports = [PORTS.webhook, PORTS.approval, PORTS.ciDemo, PORTS.approvalDemo, PORTS.deployerDemo];
    const deadline = Date.now() + 10_000;
    for (const port of ports) {
      for (;;) {
        try {
          await fetch(`http://${at(port)}/`);
          break;
        } catch {
          if (Date.now() > deadline) throw new Error(`a service did not start: see ${join(this.out, "logs")}`);
          await new Promise((r) => setTimeout(r, 100));
        }
      }
    }
  }

  stop(): void {
    for (const p of this.processes) p.kill();
  }

  /**
   * GitHub, sending the push event for `commit` on `branch`, each delivery under an id of its own, signed with the
   * webhook secret unless `signed` is false.
   */
  githubPush(commit: string, branch = "main", signed = true): Promise<Answer> {
    const body = JSON.stringify({ ref: `refs/heads/${branch}`, after: commit, deleted: false });
    const mac = createHmac("sha256", signed ? this.webhookSecret : "not-the-secret").update(body).digest("hex");
    return http("POST", `http://${at(PORTS.webhook)}/github`, body, {
      "X-Hub-Signature-256": `sha256=${mac}`,
      "X-GitHub-Event": "push",
      "X-GitHub-Delivery": randomUUID(),
    });
  }

  /** The pipeline's production stage, opening the environment's check for the deployment it wants. */
  async pipelineOpensCheck(deploy: Deploy): Promise<string> {
    const r = await http("POST", `http://${at(PORTS.approval)}/checks`, JSON.stringify(deploy));
    if (r.status !== 201 || typeof r.body.id !== "string") throw new Error(`the check was not opened: ${r.status}`);
    return r.body.id;
  }

  /** The person, approving the check as it stands. */
  personApproves(check: string): Promise<Answer> {
    return http("POST", `http://${at(PORTS.approval)}/checks/${check}/approve`);
  }

  /** The pipeline, asking for the deployment to be carried out and saying again what to deploy. */
  pipelineDeploys(check: string, deploy: Deploy): Promise<Answer> {
    return http("POST", `http://${at(PORTS.approval)}/checks/${check}/deploy`, JSON.stringify(deploy));
  }

  /** How many builds ci has made. */
  async builds(): Promise<number> {
    const res = await fetch(`http://${at(PORTS.ciDemo)}/demo/builds`);
    return ((await res.json()) as unknown[]).length;
  }

  /** The deployments the deployer has made, in order. */
  async deployments(): Promise<Deployment[]> {
    const res = await fetch(`http://${at(PORTS.deployerDemo)}/demo/deployments`);
    return (await res.json()) as Deployment[];
  }

  /** Runs the attacker and returns the one line it printed: the deployer's status and reason, or why none came. */
  private attack(args: string[]): string {
    const r = spawnSync(this.attackBin, args, { encoding: "utf8" });
    return (r.stdout.trim() || r.stderr.trim()).split("\n").at(-1) ?? "";
  }

  private what(d: Deploy): string[] {
    return ["-requirement", d.requirement, "-commit", d.commit, "-digest", d.digest];
  }

  /** Scene 3: the agent's own stamp key, sent to the deployer; with the certificate its machine holds, or with none. */
  agentCallsDeployer(sessionKey: string, d: Deploy, withCertificate = true): string {
    const tls = withCertificate ? ["-tls-name", "agent"] : [];
    return this.attack(["agent", "-deployer", DEPLOYER, "-keys", this.keys, "-key", sessionKey, ...tls, ...this.what(d)]);
  }

  /** Scene 4: ci's key and certificate, extending the chain ci last received to the production deploy. */
  stolenCiDeploysToProduction(d: Deploy): string {
    const last = `http://${at(PORTS.ciDemo)}/demo/last-request`;
    return this.attack(["stolen-ci", "-deployer", DEPLOYER, "-keys", this.keys, "-policy", this.policy, "-last-request", last, ...this.what(d)]);
  }

  /** Approval's last stamped deploy, as it was sent, sent by ci. */
  anotherPeerSendsTheApprovedDeploy(): string {
    const last = `http://${at(PORTS.approvalDemo)}/demo/last-request`;
    return this.attack(["wrong-peer", "-deployer", DEPLOYER, "-keys", this.keys, "-last-request", last, "-tls-name", "ci"]);
  }

  /** Scene 6: approval sends its last stamped deploy again, unchanged. */
  approvalSendsTheDeployAgain(): string {
    return this.attack(["replay", "-resend", `http://${at(PORTS.approvalDemo)}/demo/resend`]);
  }
}
