// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { reads, requireText, ToolError, type Tool } from "./server.ts";

export type Issue = { key: string; summary: string; description: string; team: string };

/** The ticket the demo's requirement starts from. It points at the two Confluence pages. */
export const ISSUES: Issue[] = [
  {
    key: "PAY-142",
    summary: "Retry the payment status lookup",
    description:
      "The status lookup in src/payment-status.ts gives up on the first failed request. Retry it up to three times " +
      "before reporting the failure.\n\n" +
      "Background: Confluence page 4001 (Service guidelines) and page 4002 (Provider API notes).",
    team: "payments",
  },
];

export function jiraTools(issues: Issue[] = ISSUES): Tool[] {
  return [
    {
      name: "getJiraIssue",
      description: "Get a Jira issue by its key.",
      kind: "read",
      inputSchema: { type: "object", properties: { issueKey: { type: "string" } }, required: ["issueKey"] },
      plan: reads((args) => {
        const key = requireText(args, "issueKey");
        const issue = issues.find((i) => i.key === key);
        if (issue === undefined) throw new ToolError(`no issue ${key}`);
        // The owner is the team on the server's record of the ticket, whatever the ticket's text says of itself.
        return { text: `${issue.key}: ${issue.summary}\n\n${issue.description}`, cls: "private", owner: issue.team };
      }),
    },
  ];
}
