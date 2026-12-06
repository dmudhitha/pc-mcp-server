import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod';

const execFileAsync = promisify(execFile);
const DEFAULT_CWD = os.homedir();
const MAX_OUTPUT_BYTES = 64 * 1024;

function truncateOutput(str, limit = MAX_OUTPUT_BYTES) {
  if (!str) return '';
  if (Buffer.byteLength(str, 'utf8') <= limit) return str;
  return `${str.slice(0, limit)}\n... [output truncated at ${limit} bytes]`;
}

function resolveUserPath(inputPath) {
  if (!inputPath) return DEFAULT_CWD;
  if (inputPath === '~') return DEFAULT_CWD;
  if (inputPath.startsWith('~/')) return path.join(DEFAULT_CWD, inputPath.slice(2));
  return path.isAbsolute(inputPath) ? inputPath : path.resolve(DEFAULT_CWD, inputPath);
}

export function registerPcTools(server, audit, clientIp = 'unknown') {
  server.tool(
    'run_command',
    'Execute a bash shell command on the local Linux PC as the current user and return stdout, stderr, and exit code.',
    {
      command: z.string().min(1).describe('The bash command string to run.'),
      cwd: z.string().optional().describe('Working directory (defaults to user home directory).'),
      timeout_ms: z
        .number()
        .int()
        .min(1000)
        .max(300000)
        .optional()
        .describe('Command timeout in milliseconds (default 30000, max 300000).'),
    },
    async ({ command, cwd, timeout_ms = 30000 }) => {
      const workDir = resolveUserPath(cwd);
      audit('tool_run_command', { ip: clientIp, cwd: workDir, command: command.slice(0, 300) });

      return await new Promise((resolve) => {
        const child = spawn('/bin/bash', ['-lc', command], {
          cwd: workDir,
          env: process.env,
        });

        let stdout = '';
        let stderr = '';
        let timedOut = false;

        const timer = setTimeout(() => {
          timedOut = true;
          child.kill('SIGKILL');
        }, timeout_ms);

        child.stdout.on('data', (chunk) => {
          if (stdout.length < MAX_OUTPUT_BYTES * 2) stdout += chunk.toString('utf8');
        });
        child.stderr.on('data', (chunk) => {
          if (stderr.length < MAX_OUTPUT_BYTES * 2) stderr += chunk.toString('utf8');
        });

        child.on('error', (err) => {
          clearTimeout(timer);
          resolve({
            isError: true,
            content: [{ type: 'text', text: `Failed to execute command: ${err.message}` }],
          });
        });

        child.on('close', (code, signal) => {
          clearTimeout(timer);
          const parts = [
            `exit_code: ${code ?? 'null'}${signal ? ` (signal: ${signal})` : ''}${timedOut ? ' [TIMED OUT]' : ''}`,
            `cwd: ${workDir}`,
          ];
          if (stdout) parts.push(`--- stdout ---\n${truncateOutput(stdout)}`);
          if (stderr) parts.push(`--- stderr ---\n${truncateOutput(stderr)}`);
          if (!stdout && !stderr) parts.push('(no output)');

          resolve({
            isError: timedOut || (code !== 0 && code !== null),
            content: [{ type: 'text', text: parts.join('\n') }],
          });
        });
      });
    }
  );

  server.tool(
    'read_file',
    'Read text content from a file on the local PC, optionally specifying a 1-based line range.',
    {
      file_path: z.string().min(1).describe('Absolute path or path relative to home directory.'),
      start_line: z.number().int().min(1).optional().describe('1-based starting line number.'),
      end_line: z.number().int().min(1).optional().describe('1-based inclusive ending line number.'),
    },
    async ({ file_path, start_line, end_line }) => {
      const target = resolveUserPath(file_path);
      audit('tool_read_file', { ip: clientIp, file_path: target });

      try {
        const raw = await fs.readFile(target, 'utf8');
        const lines = raw.split('\n');
        const start = start_line ? Math.max(1, start_line) : 1;
        const end = end_line ? Math.min(lines.length, end_line) : lines.length;
        const slice = lines.slice(start - 1, end);
        const numbered = slice.map((line, i) => `${start + i}: ${line}`).join('\n');
        return {
          content: [
            {
              type: 'text',
              text: `File: ${target} (lines ${start}-${end} of ${lines.length})\n\n${truncateOutput(numbered)}`,
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Error reading ${target}: ${err.message}` }],
        };
      }
    }
  );

  server.tool(
    'write_file',
    'Create, overwrite, or append text to a file on the local PC (creates parent directories automatically).',
    {
      file_path: z.string().min(1).describe('Path to write.'),
      content: z.string().describe('Content to write.'),
      append: z.boolean().optional().describe('Append instead of overwriting (default false).'),
    },
    async ({ file_path, content, append = false }) => {
      const target = resolveUserPath(file_path);
      audit('tool_write_file', { ip: clientIp, file_path: target, append, bytes: Buffer.byteLength(content) });

      try {
        await fs.mkdir(path.dirname(target), { recursive: true });
        if (append) {
          await fs.appendFile(target, content, 'utf8');
        } else {
          await fs.writeFile(target, content, 'utf8');
        }
        return {
          content: [
            {
              type: 'text',
              text: `${append ? 'Appended to' : 'Wrote'} ${target} (${Buffer.byteLength(content, 'utf8')} bytes).`,
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Error writing ${target}: ${err.message}` }],
        };
      }
    }
  );

  server.tool(
    'edit_file',
    'Replace an exact target string in an existing file on the local PC.',
    {
      file_path: z.string().min(1).describe('Path to the existing file.'),
      target: z.string().min(1).describe('Exact substring to find.'),
      replacement: z.string().describe('Replacement text.'),
      replace_all: z.boolean().optional().describe('Replace all occurrences (default false).'),
    },
    async ({ file_path, target, replacement, replace_all = false }) => {
      const resolved = resolveUserPath(file_path);
      audit('tool_edit_file', { ip: clientIp, file_path: resolved, replace_all });

      try {
        const original = await fs.readFile(resolved, 'utf8');
        if (!original.includes(target)) {
          return {
            isError: true,
            content: [{ type: 'text', text: `Target text not found in ${resolved}.` }],
          };
        }
        const updated = replace_all
          ? original.replaceAll(target, replacement)
          : original.replace(target, replacement);
        await fs.writeFile(resolved, updated, 'utf8');
        return {
          content: [{ type: 'text', text: `Updated ${resolved} successfully.` }],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Error editing ${resolved}: ${err.message}` }],
        };
      }
    }
  );

  server.tool(
    'list_directory',
    'List files and directories inside a path on the local PC with types, sizes, and modification times.',
    {
      dir_path: z.string().optional().describe('Directory path (defaults to home directory).'),
    },
    async ({ dir_path }) => {
      const target = resolveUserPath(dir_path);
      audit('tool_list_directory', { ip: clientIp, dir_path: target });

      try {
        const entries = await fs.readdir(target, { withFileTypes: true });
        const rows = await Promise.all(
          entries.slice(0, 300).map(async (entry) => {
            const fullPath = path.join(target, entry.name);
            try {
              const st = await fs.lstat(fullPath);
              const kind = entry.isDirectory() ? 'dir' : entry.isSymbolicLink() ? 'link' : 'file';
              return `${kind.padEnd(4)}  ${String(st.size).padStart(10)}  ${st.mtime.toISOString()}  ${entry.name}`;
            } catch {
              return `????  ${'0'.padStart(10)}  unknown                   ${entry.name}`;
            }
          })
        );
        const suffix = entries.length > 300 ? `\n... (${entries.length - 300} more entries)` : '';
        return {
          content: [{ type: 'text', text: `Directory: ${target}\n\n${rows.join('\n')}${suffix}` }],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Error listing ${target}: ${err.message}` }],
        };
      }
    }
  );

  server.tool(
    'search_files',
    'Search for files by name pattern or search text inside files in a directory.',
    {
      dir_path: z.string().optional().describe('Root directory to search (defaults to home directory).'),
      name_pattern: z.string().optional().describe('Filename glob pattern (e.g. "*.php").'),
      text_query: z.string().optional().describe('Text/regex query to search inside files.'),
      max_results: z.number().int().min(1).max(200).optional().describe('Max matches to return (default 50).'),
    },
    async ({ dir_path, name_pattern, text_query, max_results = 50 }) => {
      const target = resolveUserPath(dir_path);
      audit('tool_search_files', { ip: clientIp, dir_path: target, name_pattern, text_query });

      try {
        if (text_query) {
          const args = ['-rnI', '--max-count=5', '--exclude-dir=node_modules', '--exclude-dir=.git'];
          if (name_pattern) args.push(`--include=${name_pattern}`);
          args.push('--', text_query, target);
          try {
            const { stdout } = await execFileAsync('grep', args, { timeout: 20000, maxBuffer: 2 * 1024 * 1024 });
            const lines = stdout.trim().split('\n').slice(0, max_results);
            return { content: [{ type: 'text', text: truncateOutput(lines.join('\n') || 'No matches.') }] };
          } catch (err) {
            if (err.code === 1) {
              return { content: [{ type: 'text', text: 'No matches found.' }] };
            }
            throw err;
          }
        }

        const findArgs = [target, '-maxdepth', '5'];
        if (name_pattern) findArgs.push('-iname', name_pattern);
        const { stdout } = await execFileAsync('find', findArgs, { timeout: 20000, maxBuffer: 2 * 1024 * 1024 });
        const lines = stdout.trim().split('\n').slice(0, max_results);
        return { content: [{ type: 'text', text: truncateOutput(lines.join('\n') || 'No files found.') }] };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Search error: ${err.message}` }],
        };
      }
    }
  );

  server.tool(
    'system_info',
    'Get system overview of the local PC: hostname, user, OS, uptime, CPU, RAM, and disk usage.',
    {},
    async () => {
      audit('tool_system_info', { ip: clientIp });

      let disk = '';
      try {
        const { stdout } = await execFileAsync('df', ['-h', '/'], { timeout: 5000 });
        disk = stdout.trim();
      } catch {
        disk = 'unavailable';
      }

      const info = [
        `hostname: ${os.hostname()}`,
        `user: ${os.userInfo().username} (home: ${os.homedir()})`,
        `platform: ${os.platform()} ${os.release()} (${os.arch()})`,
        `cpus: ${os.cpus().length} x ${os.cpus()[0]?.model || 'unknown'}`,
        `memory: ${Math.round(os.freemem() / 1024 / 1024)} MB free / ${Math.round(os.totalmem() / 1024 / 1024)} MB total`,
        `loadavg: ${os.loadavg().map((n) => n.toFixed(2)).join(', ')}`,
        `uptime_sec: ${Math.floor(os.uptime())}`,
        '',
        'disk:',
        disk,
      ].join('\n');

      return { content: [{ type: 'text', text: info }] };
    }
  );
}
