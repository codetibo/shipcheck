#!/usr/bin/env node
/**
 * Cut a release from the changelog.
 *
 * Takes the notes already written under `## [Unreleased]`, moves them into a new
 * `## [x.y.z]` section, writes the same version into package.json, and hands the
 * notes to the caller (stdout and `--notes-file`) so `gh release create` does not
 * have to invent them.
 *
 * Usage: node scripts/release.mjs <x.y.z|patch|minor|major> [--dry-run]
 *        [--notes-file <path>] [--date <YYYY-MM-DD>]
 *
 * Exit 1 with a message on any inconsistency: no Unreleased notes, a tag that
 * already exists, a version that does not move forward.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';

const CHANGELOG = 'CHANGELOG.md';
const PACKAGE = 'package.json';
const REPO_URL = 'https://github.com/codetibo/shipcheck';
const UNRELEASED = '## [Unreleased]';

function parseVersion(value) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(value ?? ''));
  return match ? match.slice(1).map(Number) : null;
}

export function nextVersion(current, spec) {
  const parsed = parseVersion(current);
  if (!parsed) throw new Error(`package.json version "${current}" is not x.y.z`);
  if (parseVersion(spec)) return spec;
  const [major, minor, patch] = parsed;
  switch (spec) {
    case 'major':
      return `${major + 1}.0.0`;
    case 'minor':
      return `${major}.${minor + 1}.0`;
    case 'patch':
      return `${major}.${minor}.${patch + 1}`;
    default:
      throw new Error(`unknown version "${spec}": pass x.y.z, patch, minor or major`);
  }
}

export function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);
  if (!left || !right) throw new Error(`cannot compare "${a}" with "${b}"`);
  for (let index = 0; index < 3; index++) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return 0;
}

/** Move the Unreleased notes into a dated section and repoint the link refs. */
export function releaseChangelog(text, version, date) {
  const start = text.indexOf(UNRELEASED);
  if (start === -1) throw new Error(`CHANGELOG.md has no "${UNRELEASED}" heading`);

  const afterHeading = start + UNRELEASED.length;
  const nextHeading = text.indexOf('\n## [', afterHeading);
  if (nextHeading === -1) throw new Error('CHANGELOG.md has no released section to insert before');

  const notes = text.slice(afterHeading, nextHeading).trim();
  if (!notes) throw new Error('the Unreleased section is empty: write the notes first');

  const section = `${UNRELEASED}\n\n## [${version}] — ${date}\n\n${notes}\n`;
  let out = `${text.slice(0, start)}${section}${text.slice(nextHeading)}`;

  out = out.replace(
    /^\[Unreleased\]: .*$/m,
    `[Unreleased]: ${REPO_URL}/compare/v${version}...HEAD\n[${version}]: ${REPO_URL}/releases/tag/v${version}`,
  );
  return { text: out, notes };
}

function parseArgs(argv) {
  const args = { spec: null, dryRun: false, notesFile: null, date: null };
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === '--dry-run') args.dryRun = true;
    else if (arg === '--notes-file') args.notesFile = argv[++index] ?? null;
    else if (arg === '--date') args.date = argv[++index] ?? null;
    else if (arg.startsWith('--')) throw new Error(`unknown flag ${arg}`);
    else if (!args.spec) args.spec = arg;
    else throw new Error(`unexpected argument ${arg}`);
  }
  if (!args.spec) throw new Error('pass a version: x.y.z, patch, minor or major');
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const pkg = JSON.parse(await fs.readFile(PACKAGE, 'utf8'));
  const changelog = await fs.readFile(CHANGELOG, 'utf8');

  const current = String(pkg.version ?? '');
  const version = nextVersion(current, args.spec);
  if (compareVersions(version, current) <= 0) {
    throw new Error(`${version} does not move forward from ${current}`);
  }
  if (!changelog.includes(`## [${current}]`)) {
    throw new Error(`CHANGELOG.md has no section for the current version ${current}`);
  }

  const tag = `v${version}`;
  try {
    execFileSync('git', ['rev-parse', '--verify', `refs/tags/${tag}`], { stdio: 'ignore' });
    throw new Error(`tag ${tag} already exists`);
  } catch (error) {
    if (error.message === `tag ${tag} already exists`) throw error;
    // A missing tag is what we want; anything else surfaces below.
  }

  const date = args.date ?? new Date().toISOString().slice(0, 10);
  const released = releaseChangelog(changelog, version, date);

  if (args.dryRun) {
    console.log(`release: ${current} -> ${version} (${tag}), dry run, nothing written`);
    console.log('');
    console.log(released.notes);
    return;
  }

  pkg.version = version;
  await fs.writeFile(CHANGELOG, released.text, 'utf8');
  await fs.writeFile(PACKAGE, `${JSON.stringify(pkg, null, 2)}\n`, 'utf8');
  // package-lock.json carries the version and engines too; regenerating the
  // metadata here is what keeps `scripts/check-lockfile.mjs` green.
  execFileSync('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], {
    stdio: 'ignore',
  });
  if (args.notesFile) {
    await fs.mkdir(path.dirname(path.resolve(args.notesFile)), { recursive: true });
    await fs.writeFile(args.notesFile, `${released.notes}\n`, 'utf8');
  }
  if (process.env.GITHUB_OUTPUT) {
    await fs.appendFile(process.env.GITHUB_OUTPUT, `version=${version}\ntag=${tag}\n`);
  }

  console.log(`release: ${current} -> ${version} (${tag})`);
  console.log('release: wrote CHANGELOG.md, package.json and package-lock.json metadata');
}

main().catch((error) => {
  console.error(`release: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
