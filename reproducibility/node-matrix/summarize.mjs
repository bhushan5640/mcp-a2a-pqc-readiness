#!/usr/bin/env node
// Summarize the curated, reviewed matrix. This reads no network resources.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const input = process.argv[2] ?? path.resolve(here, '../../data/client-runtime-observations.csv');
const lines = fs.readFileSync(input, 'utf8').trimEnd().split(/\r?\n/);
const header = lines.shift().split(',');
const rows = lines.map((line) => {
  const cells = line.split(',');
  if (cells.length !== header.length) throw new Error(`Malformed CSV row: ${line}`);
  return Object.fromEntries(header.map((key, i) => [key, cells[i]]));
});
if (rows.length !== 30 || new Set(rows.map((r) => r.authority)).size !== 10) {
  throw new Error(`Expected 30 observations over 10 authorities; got ${rows.length}`);
}
const expected = {
  '22.14.0': { X25519: 10 },
  '22.23.3': { X25519: 4, X25519MLKEM768: 6 },
  '24.22.0': { X25519: 4, X25519MLKEM768: 6 },
};
const observed = {};
for (const row of rows) {
  observed[row.client_version] ??= {};
  observed[row.client_version][row.selected_group] = (observed[row.client_version][row.selected_group] ?? 0) + 1;
}
if (JSON.stringify(observed) !== JSON.stringify(expected)) {
  throw new Error(`Group counts changed: ${JSON.stringify(observed)}`);
}
console.log(JSON.stringify({ rows: rows.length, authorities: new Set(rows.map((r) => r.authority)).size, group_counts: observed }, null, 2));
