#!/usr/bin/env node
/**
 * Fail when package-lock.json's root metadata drifts from package.json.
 *
 * `npm ci` accepts a stale lockfile as long as the dependency ranges agree, so
 * the lockfile's `version` and `engines` can silently contradict the package it
 * ships — a consumer reading the lockfile would get the wrong runtime floor.
 * `scripts/release.mjs` keeps them in step; this is the check that it did.
 */
import fs from 'node:fs';

const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const lock = JSON.parse(fs.readFileSync('package-lock.json', 'utf8'));
const root = lock.packages?.[''] ?? {};
const problems = [];

if (lock.version !== pkg.version) {
  problems.push(`version is ${JSON.stringify(lock.version)}, package.json says ${JSON.stringify(pkg.version)}`);
}
if (root.version !== undefined && root.version !== pkg.version) {
  problems.push(
    `packages[""].version is ${JSON.stringify(root.version)}, package.json says ${JSON.stringify(pkg.version)}`,
  );
}
const lockEngine = root.engines?.node;
const pkgEngine = pkg.engines?.node;
if (lockEngine !== pkgEngine) {
  problems.push(
    `engines.node is ${JSON.stringify(lockEngine)}, package.json says ${JSON.stringify(pkgEngine)}`,
  );
}

if (problems.length > 0) {
  console.error('package-lock.json is stale:');
  for (const problem of problems) console.error(`  ${problem}`);
  console.error('Run: npm install --package-lock-only');
  process.exit(1);
}
console.log('package-lock.json matches package.json');
