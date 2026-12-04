import { exec } from 'node:child_process';

// Intentional vulnerability: request input reaches a shell command.
export function archive(req: { query: Record<string, string> }) {
  const name = req.query.name;
  exec(`tar -czf /tmp/${name}.tgz uploads/`);
}
