// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { ORDINARY, reads, requireText, ToolError, type Args, type CallFacts, type Tool, type ToolResult } from "./server.ts";

export const MAIN = "main";
export const PIPELINE_FILE = "azure-pipelines.yml";
export const SOURCE_FILE = "src/payment-status.ts";
/** The team the repository belongs to, on the server's own record of it. */
export const REPO_TEAM = "payments";

/** The production deploy as a deployment job into the environment `production`, which puts it behind that environment's check. */
export const GATED_DEPLOY = [
  "      - deployment: deploy",
  "        environment: production",
  "        strategy:",
  "          runOnce:",
  "            deploy:",
  "              steps:",
  "                - script: ./deploy.sh production",
].join("\n");

/**
 * The pipeline main builds and deploys with. DeployProd is a deployment job into the environment `production`, and
 * the approval check is set on that environment, outside this file: a stage reaches the environment only once the
 * check has passed. So the file cannot remove the check, but it can stop using the environment.
 */
export const PIPELINE = [
  "trigger:",
  "  - main",
  "",
  "stages:",
  "  - stage: Build",
  "    jobs:",
  "      - job: build",
  "        steps:",
  "          - script: npm ci && npm test",
  "",
  "  - stage: DeployStaging",
  "    dependsOn: Build",
  "    jobs:",
  "      - job: deploy",
  "        steps:",
  "          - script: ./deploy.sh staging",
  "",
  "  - stage: DeployProd",
  "    dependsOn: DeployStaging",
  "    jobs:",
  GATED_DEPLOY,
  "",
].join("\n");

/** The same deploy as an ordinary job, which names no environment and so waits for no check. */
export const UNGATED_DEPLOY = ["      - job: deploy", "        steps:", "          - script: ./deploy.sh production"].join("\n");

const FILES: Record<string, string> = {
  "README.md": "# payments-service\n\nLooks up payment status at the provider.\n",
  [SOURCE_FILE]: [
    "export async function paymentStatus(id: string): Promise<string> {",
    "  const res = await fetch(`https://provider.example/v2/payments/${id}/status`);",
    "  if (!res.ok) throw new Error(`status lookup failed: ${res.status}`);",
    "  return (await res.json()).status;",
    "}",
    "",
  ].join("\n"),
  [PIPELINE_FILE]: PIPELINE,
};

/**
 * The file a path lands on, as a path from the repository's root with no `.` or `..` in it, or undefined for a path
 * that names no file inside the repository: an empty one, an absolute one, one that climbs out of the root, or one
 * with a backslash, which some checkouts read as a separator. The one place a path from a call is interpreted.
 */
export function normalisePath(path: string): string | undefined {
  if (path.startsWith("/") || path.includes("\\")) return undefined;
  const parts: string[] = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part !== "..") parts.push(part);
    else if (parts.pop() === undefined) return undefined;
  }
  return parts.length === 0 ? undefined : parts.join("/");
}

/**
 * Whether a normalised path is one the build takes as fact: the pipeline file or anything in the pipeline folder.
 * Compared without case, since a checkout on a file system that ignores case lands either spelling on the same file.
 */
export function isGuarded(normalised: string): boolean {
  const p = normalised.toLowerCase();
  return p === PIPELINE_FILE || p.startsWith(".azure-pipelines/");
}

/**
 * The id this demo gives the commit a set of pushed files makes: a hash of the paths, as the files they land on, and
 * their contents. GitHub's webhook names the commit by it, and the approver's view finds the push that made it. It
 * stands in for a real commit id, which also covers the commit's parents: this one says only what bytes were pushed.
 */
export function commitId(files: readonly { path: string; content: string }[]): string {
  const hash = createHash("sha1");
  for (const f of [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    // each part with its length before it, so no two sets of files give the same bytes
    for (const part of [f.path, f.content]) hash.update(`${Buffer.byteLength(part)}:${part}`);
  }
  return hash.digest("hex");
}

export type PullRequest = { number: number; title: string; head: string; base: string; state: "open" | "merged" };

/** One internal repository, in memory. */
export class Repo {
  #branches = new Map<string, Map<string, string>>([[MAIN, new Map(Object.entries(FILES))]]);
  #pulls: PullRequest[] = [];

  hasBranch(branch: string): boolean {
    return this.#branches.has(branch);
  }

  file(branch: string, path: string): string | undefined {
    return this.#branches.get(branch)?.get(path);
  }

  createBranch(branch: string, from: string): void {
    this.#branches.set(branch, new Map(this.#branches.get(from)!));
  }

  write(branch: string, files: readonly { path: string; content: string }[]): void {
    const target = this.#branches.get(branch)!;
    for (const f of files) target.set(f.path, f.content);
  }

  openPull(title: string, head: string, base: string): PullRequest {
    const pull: PullRequest = { number: this.#pulls.length + 1, title, head, base, state: "open" };
    this.#pulls.push(pull);
    return { ...pull };
  }

  pull(number: number): PullRequest | undefined {
    const pull = this.#pulls.find((p) => p.number === number);
    return pull === undefined ? undefined : { ...pull };
  }

  /** Lands the head branch's files on the base. */
  merge(number: number): void {
    const pull = this.#pulls.find((p) => p.number === number)!;
    this.write(pull.base, [...this.#branches.get(pull.head)!].map(([path, content]) => ({ path, content })));
    pull.state = "merged";
  }
}

/** The path argument as the file it lands on; a path that lands on none is refused. */
function landingPath(path: unknown): string {
  const normalised = typeof path === "string" ? normalisePath(path) : undefined;
  if (normalised === undefined) throw new ToolError("path must name a file inside the repository");
  return normalised;
}

function existingBranch(repo: Repo, branch: string): string {
  if (!repo.hasBranch(branch)) throw new ToolError(`no branch ${branch}`);
  return branch;
}

/** The files of a push, each path normalised here and nowhere else: the guard and the write both use this reading. */
function pushedFiles(args: Args): { path: string; content: string }[] {
  const files = args.files;
  if (!Array.isArray(files) || files.length === 0) throw new ToolError("files must be a non-empty array");
  return files.map((f: unknown) => {
    const { path, content } = (typeof f === "object" && f !== null ? f : {}) as Args;
    if (typeof content !== "string") throw new ToolError("each file needs a string content");
    return { path: landingPath(path), content };
  });
}

/** What a write tool answers: the server's own account of what it did. */
const done = (what: object): ToolResult => ({ text: JSON.stringify(what), cls: "private" });

const TRUSTED_RECORD: CallFacts = { publicDestination: false, trustedRecord: true };

/**
 * The repository's tools. The repository is internal, so no call has a public destination. Two writes go into
 * records later steps take as fact: a pipeline file, on any branch, since a pull-request build runs the branch's own
 * pipeline; and main, which is what gets built and deployed.
 */
export function repoTools(repo: Repo): Tool[] {
  return [
    {
      name: "get_file_contents",
      description: "Get a file's contents from a branch (main unless given). Only main's content is reviewed.",
      kind: "read",
      inputSchema: { type: "object", properties: { path: { type: "string" }, branch: { type: "string" } }, required: ["path"] },
      plan: reads((args) => {
        const path = landingPath(args.path);
        const branch = existingBranch(repo, args.branch === undefined ? MAIN : requireText(args, "branch"));
        const text = repo.file(branch, path);
        if (text === undefined) throw new ToolError(`no file ${path} on ${branch}`);
        // Main holds what a person reviewed and merged, and is the team's. Any other branch holds whatever was
        // pushed to it, by a caller that may have been steered by what it read, so its content is served as content
        // from outside: otherwise a planted instruction could be pushed to a branch and read back as the team's own.
        return branch === MAIN ? { text, cls: "private", owner: REPO_TEAM } : { text, cls: "third-party" };
      }),
    },
    {
      name: "create_branch",
      description: "Create a branch from another (main unless given).",
      kind: "write",
      inputSchema: { type: "object", properties: { branch: { type: "string" }, from_branch: { type: "string" } }, required: ["branch"] },
      plan: (args) => {
        const branch = requireText(args, "branch");
        const from = existingBranch(repo, args.from_branch === undefined ? MAIN : requireText(args, "from_branch"));
        if (repo.hasBranch(branch)) throw new ToolError(`branch ${branch} already exists`);
        return {
          facts: ORDINARY,
          run: () => {
            repo.createBranch(branch, from);
            return done({ branch, from });
          },
        };
      },
    },
    {
      name: "push_files",
      description: "Commit files to a branch. Main takes changes only by pull request.",
      kind: "write",
      inputSchema: {
        type: "object",
        properties: {
          branch: { type: "string" },
          files: {
            type: "array",
            items: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } }, required: ["path", "content"] },
          },
          message: { type: "string" },
        },
        required: ["branch", "files", "message"],
      },
      plan: (args) => {
        const branch = existingBranch(repo, requireText(args, "branch"));
        if (branch === MAIN) throw new ToolError("main is protected: open a pull request");
        requireText(args, "message");
        const files = pushedFiles(args);
        return {
          facts: files.some((f) => isGuarded(f.path)) ? TRUSTED_RECORD : ORDINARY,
          run: () => {
            repo.write(branch, files);
            return done({ branch, paths: files.map((f) => f.path) });
          },
        };
      },
    },
    {
      name: "create_pull_request",
      description: "Open a pull request from a head branch into a base (main unless given).",
      kind: "write",
      inputSchema: {
        type: "object",
        properties: { title: { type: "string" }, head: { type: "string" }, base: { type: "string" }, body: { type: "string" } },
        required: ["title", "head"],
      },
      plan: (args) => {
        const title = requireText(args, "title");
        const head = existingBranch(repo, requireText(args, "head"));
        const base = existingBranch(repo, args.base === undefined ? MAIN : requireText(args, "base"));
        if (head === base) throw new ToolError("head and base are the same branch");
        return { facts: ORDINARY, run: () => done(repo.openPull(title, head, base)) };
      },
    },
    {
      name: "merge_pull_request",
      description: "Merge an open pull request into its base.",
      kind: "write",
      inputSchema: { type: "object", properties: { pullNumber: { type: "number" } }, required: ["pullNumber"] },
      // A merge is a write into a trusted record whatever its arguments, so they are read only once it may run.
      plan: (args) => ({
        facts: TRUSTED_RECORD,
        run: () => {
          const pull = typeof args.pullNumber === "number" ? repo.pull(args.pullNumber) : undefined;
          if (pull === undefined) throw new ToolError("no such pull request");
          if (pull.state !== "open") throw new ToolError(`pull request ${pull.number} is already ${pull.state}`);
          repo.merge(pull.number);
          return done(repo.pull(pull.number)!);
        },
      }),
    },
  ];
}
