// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import type { ServerPolicy } from "@paztport/mcp";
import { loadServerConfig } from "../../../agents-mcp/mock-github-mcp/src/paztport.ts";

export const SERVER_IDS = ["jira", "confluence", "repo"] as const;
export type ServerId = (typeof SERVER_IDS)[number];

/** The service that runs server `id`'s tools: the second hop of its responses, as the setup script names it. */
export const toolsService = (id: ServerId): string => `${id}-tools`;

/** Loads and checks the files the setup script wrote for server `id` into `dir`. */
export function loadConfig(id: ServerId, dir: string, now: number = Date.now()): ServerPolicy {
  return loadServerConfig(dir, now, { tools: toolsService(id), serverId: id, inst: `mock-${id}-1` });
}
