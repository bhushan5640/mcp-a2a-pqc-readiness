#!/usr/bin/env node
// Summarize the curated 251-authority default-profile dataset offline.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const input = process.argv[2] ?? path.resolve(here, '../../data/authority-tls-observations.csv');
const lines = fs.readFileSync(input, 'utf8').trimEnd().split(/\r?\n/);
const header = lines.shift().split(',');
const rows = lines.map((line) => {
  const cells = line.split(',');
  if (cells.length !== header.length) throw new Error(`Malformed CSV row: ${line}`);
  return Object.fromEntries(header.map((key, i) => [key, cells[i]]));
});
const groupCounts = {};
const outcomeCounts = {};
for (const row of rows) {
  groupCounts[row.selected_group_class] = (groupCounts[row.selected_group_class] ?? 0) + 1;
  outcomeCounts[row.outcome] = (outcomeCounts[row.outcome] ?? 0) + 1;
}
const stratumCounts = {};
for (const row of rows) for (const stratum of row.selection_strata.split(';').filter(Boolean)) stratumCounts[stratum] = (stratumCounts[stratum] ?? 0) + 1;
const authorityCount = new Set(rows.map((r) => r.authority)).size;
const summary = { authorities: authorityCount, rows: rows.length, group_classes: groupCounts, outcomes: outcomeCounts, overlapping_strata: stratumCounts };
const expectedGroups = { hybrid: 192, classical: 48, unknown: 11 };
const expectedOutcomes = { verified_handshake: 240, transport_or_handshake_failure_unknown: 7, dns_or_address_policy_failure: 4 };
const expectedStrata = { mcp_leading: 30, mcp_random_url_sample: 163, a2a_advertised_service: 52, a2a_card_metadata: 50, authorization_issuer: 2 };
const stable = (obj) => JSON.stringify(Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b))));
if (rows.length !== 251 || authorityCount !== 251 || stable(summary.group_classes) !== stable(expectedGroups) || stable(summary.outcomes) !== stable(expectedOutcomes) || stable(summary.overlapping_strata) !== stable(expectedStrata)) throw new Error(`Curated summary mismatch: ${JSON.stringify(summary)}`);
console.log(JSON.stringify(summary, null, 2));
