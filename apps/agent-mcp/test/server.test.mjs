import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, access, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { Readable } from 'node:stream';

import { TOOLS, createServer as createMcpServer, runStdio, toolList } from '../src/server.mjs';

function fakeApi(overrides = {}) {
  return {
    getStatus: async () => ({ email: 'analyst@example.test', organizationId: 'org-1' }),
    listAssessments: async () => [
      { id: 'a-1', status: 'complete' },
      { id: 'a-2', status: 'running' },
    ],
    getAssessment: async (id) => ({ id, status: 'complete' }),
    getActivity: async (id) => ({ entries: [{ type: 'step', message: id }] }),
    getFindings: async () => [
      { title: 'lead', depth: 'observed' },
      { title: 'real', depth: 'impact' },
    ],
    downloadReport: async () => new Uint8Array([37, 80, 68, 70]),
    exportSarif: async () => new TextEncoder().encode('{"version":"2.1.0"}'),
    exposureCheck: async ({ domain, email }) => ({
      report: { domain, headline: 'to_fix' },
      emailed: email !== undefined,
      subdomains: Array.from({ length: 120 }, (_, index) => `s${index}.${domain}`),
    }),
    ...overrides,
  };
}

function call(server, name, args = {}) {
  return server.handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: args },
  });
}

test('initialize advertises tools and the server identity', async () => {
  const server = createMcpServer({ api: fakeApi() });
  const response = await server.handle({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(response.result.protocolVersion, '2025-06-18');
  assert.equal(response.result.serverInfo.name, 'merovea-agent-mcp');
  assert.deepEqual(response.result.capabilities, { tools: { listChanged: false } });
});

test('tools/list exposes only protocol fields and every tool has a schema', () => {
  const tools = toolList();
  assert.equal(tools.length, TOOLS.length);
  assert.ok(tools.every((tool) => tool.handler === undefined));
  assert.ok(tools.every((tool) => tool.inputSchema.type === 'object'));
  assert.deepEqual(
    tools.map((tool) => tool.name),
    [
      'merovea_status',
      'merovea_list_assessments',
      'merovea_get_assessment',
      'merovea_get_assessment_activity',
      'merovea_get_findings',
      'merovea_download_report',
      'merovea_export_sarif',
      'merovea_exposure_check',
    ],
  );
});

test('notifications are not answered and unknown methods fail', async () => {
  const server = createMcpServer({ api: fakeApi() });
  assert.equal(
    await server.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    null,
  );
  const response = await server.handle({ jsonrpc: '2.0', id: 2, method: 'resources/list' });
  assert.equal(response.error.code, -32601);
});

test('tools/call validates required arguments', async () => {
  const server = createMcpServer({ api: fakeApi() });
  const response = await call(server, 'merovea_get_assessment');
  assert.equal(response.result.isError, true);
  assert.match(response.result.content[0].text, /requires the string argument "id"/);
  const empty = await call(server, 'merovea_get_assessment', { id: '' });
  assert.equal(empty.result.isError, true);
  const unknown = await call(server, 'merovea_missing');
  assert.equal(unknown.result.isError, true);
  assert.match(unknown.result.content[0].text, /unknown tool/);
});

test('tools/call filters findings by minimum depth', async () => {
  const server = createMcpServer({ api: fakeApi() });
  const response = await call(server, 'merovea_get_findings', { id: 'a-1', minDepth: 'impact' });
  assert.deepEqual(JSON.parse(response.result.content[0].text), [
    { title: 'real', depth: 'impact' },
  ]);
});

test('tools/call rejects an unknown minimum depth', async () => {
  const server = createMcpServer({ api: fakeApi() });
  const response = await call(server, 'merovea_get_findings', { id: 'a-1', minDepth: 'guessed' });
  assert.equal(response.result.isError, true);
  assert.match(response.result.content[0].text, /unknown minDepth "guessed"/);
});

test('report and SARIF writers stay inside the output directory', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'merovea-output-'));
  const server = createMcpServer({ api: fakeApi(), outputDir: directory });

  for (const name of ['merovea_download_report', 'merovea_export_sarif']) {
    const escaped = await call(server, name, { id: 'a-1', out: '../escape.bin' });
    assert.equal(escaped.result.isError, true);
    assert.match(escaped.result.content[0].text, /refusing to write outside/);
  }
  await assert.rejects(access(join(directory, '..', 'escape.bin')));

  const written = await call(server, 'merovea_download_report', { id: 'a-1', out: 'report.pdf' });
  assert.equal(written.result.isError, undefined);
  assert.deepEqual(await readFile(join(directory, 'report.pdf')), Buffer.from('%PDF'));
});

test('tools/call turns a session error into an MCP tool error', async () => {
  const server = createMcpServer({
    api: fakeApi({
      getStatus: async () => {
        throw new Error('not connected: run `npx -y @merovea/agent-cli@1 login` first');
      },
    }),
    log: () => undefined,
  });
  const response = await call(server, 'merovea_status');
  assert.equal(response.result.isError, true);
  assert.match(response.result.content[0].text, /not connected/);
});

test('tools/call filters or returns all findings and assessments', async () => {
  const server = createMcpServer({ api: fakeApi() });
  const all = await call(server, 'merovea_get_findings', { id: 'a-1' });
  assert.equal(JSON.parse(all.result.content[0].text).length, 2);
  const running = await call(server, 'merovea_list_assessments', { status: 'running' });
  assert.deepEqual(JSON.parse(running.result.content[0].text), [{ id: 'a-2', status: 'running' }]);
  const everything = await call(server, 'merovea_list_assessments');
  assert.equal(JSON.parse(everything.result.content[0].text).length, 2);
  const status = await call(server, 'merovea_status');
  assert.match(status.result.content[0].text, /analyst@example\.test/);
  const assessment = await call(server, 'merovea_get_assessment', { id: 'a-1' });
  assert.equal(JSON.parse(assessment.result.content[0].text).id, 'a-1');
  const activity = await call(server, 'merovea_get_assessment_activity', { id: 'a-1' });
  assert.equal(JSON.parse(activity.result.content[0].text).entries[0].message, 'a-1');
});

test('report downloads use default names and formats', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'merovea-output-default-'));
  const server = createMcpServer({ api: fakeApi(), outputDir: directory });
  const report = await call(server, 'merovea_download_report', { id: 'a-1' });
  assert.equal(JSON.parse(report.result.content[0].text).path, join(directory, 'a-1.pdf'));
  const docx = await call(server, 'merovea_download_report', { id: 'a-1', format: 'docx' });
  assert.equal(JSON.parse(docx.result.content[0].text).format, 'docx');
  const sarif = await call(server, 'merovea_export_sarif', { id: 'a-1' });
  assert.equal(JSON.parse(sarif.result.content[0].text).path, join(directory, 'a-1.sarif'));
  await readFile(join(directory, 'a-1.sarif'));
  await readFile(join(directory, 'a-1.docx'));
});

test('invalid JSON-RPC envelopes and non-Error failures are reported', async () => {
  const logged = [];
  const server = createMcpServer({
    api: fakeApi({
      getStatus: async () => {
        throw 'plain failure';
      },
    }),
    log: (line) => logged.push(line),
  });
  assert.deepEqual(await server.handle(null), {
    jsonrpc: '2.0',
    id: null,
    error: { code: -32600, message: 'invalid request' },
  });
  assert.deepEqual(await server.handle([]), {
    jsonrpc: '2.0',
    id: null,
    error: { code: -32600, message: 'invalid request' },
  });
  assert.deepEqual(await server.handle({ jsonrpc: '2.0', id: 7 }), {
    jsonrpc: '2.0',
    id: 7,
    error: { code: -32600, message: 'invalid request' },
  });
  assert.deepEqual(
    await server.handle({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: {} }),
    {
      jsonrpc: '2.0',
      id: 8,
      error: { code: -32602, message: 'tools/call requires a tool name' },
    },
  );
  assert.deepEqual(await server.handle({ jsonrpc: '2.0', id: 9, method: 'ping' }), {
    jsonrpc: '2.0',
    id: 9,
    result: {},
  });
  const failed = await server.handle({
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: { name: 'merovea_status', arguments: null },
  });
  assert.equal(failed.result.isError, true);
  assert.equal(failed.result.content[0].text, 'plain failure');
  assert.match(logged[0], /merovea_status: plain failure/);
});

test('stdio skips blanks, reports parse errors and ignores notifications', async () => {
  const chunks = [];
  await runStdio({
    api: fakeApi(),
    input: Readable.from([
      '\n',
      '{not json}\n',
      `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`,
      `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })}\n`,
    ]),
    output: {
      write: (chunk) => {
        chunks.push(chunk);
      },
    },
  });
  const responses = chunks.map((chunk) => JSON.parse(chunk));
  assert.equal(responses.length, 2);
  assert.equal(responses[0].error.code, -32700);
  assert.deepEqual(responses[1], { jsonrpc: '2.0', id: 1, result: {} });
});

test('the stdio server answers a real client over a fixture API', async () => {
  const requests = [];
  const http = createServer((request, response) => {
    requests.push(`${request.method} ${request.url}`);
    if (request.url === '/jobs') {
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ jobs: [{ id: 'a-1', status: 'complete' }] }));
      return;
    }
    response.statusCode = 404;
    response.end(JSON.stringify({ error: 'not found' }));
  });
  await new Promise((resolve) => http.listen(0, '127.0.0.1', resolve));
  const { port } = http.address();
  const directory = await mkdtemp(join(tmpdir(), 'merovea-agent-mcp-'));
  const config = join(directory, 'agent.json');
  await writeFile(
    config,
    JSON.stringify({
      baseUrl: `http://127.0.0.1:${port}`,
      accessToken: 'test-token',
      refreshToken: 'test-refresh',
      accessExpiresAt: Date.now() + 3600_000,
    }),
  );

  const child = spawn(process.execPath, [fileURLToPath(new URL('../bin/merovea-agent-mcp.mjs', import.meta.url))], {
    env: { ...process.env, MEROVEA_AGENT_CONFIG: config },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const lines = [];
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    for (const line of chunk.split('\n')) if (line.trim() !== '') lines.push(JSON.parse(line));
  });
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
  child.stdin.write(
    `${JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'merovea_list_assessments', arguments: {} },
    })}\n`,
  );
  child.stdin.end();

  const exitCode = await new Promise((resolve) => child.on('close', resolve));
  http.close();
  assert.equal(exitCode, 0);
  assert.equal(lines.length, 2);
  assert.equal(lines[0].result.protocolVersion, '2025-06-18');
  assert.deepEqual(JSON.parse(lines[1].result.content[0].text), [
    { id: 'a-1', status: 'complete' },
  ]);
  assert.deepEqual(requests, ['GET /jobs']);
  assert.match(child.spawnargs.join(' '), /merovea-agent-mcp\.mjs/);
});

test('the exposure check forwards the domain and bounds the subdomain list', async () => {
  const calls = [];
  const server = createMcpServer({
    api: fakeApi({
      exposureCheck: async (request) => {
        calls.push(request);
        return {
          report: { domain: 'example.com', headline: 'to_fix' },
          emailed: request.email !== undefined,
          subdomains: Array.from({ length: 120 }, (_, index) => `s${index}.example.com`),
        };
      },
    }),
  });

  const response = await call(server, 'merovea_exposure_check', {
    domain: 'example.com',
    email: 'analyst@example.test',
  });
  const result = JSON.parse(response.result.content[0].text);

  assert.deepEqual(calls, [{ domain: 'example.com', email: 'analyst@example.test' }]);
  assert.equal(result.emailed, true);
  assert.equal(result.subdomains.length, 100);
  assert.equal(result.subdomainCount, 120);
  assert.equal(result.report.headline, 'to_fix');
});

test('the exposure check requires a domain and reports a rate limit as a tool error', async () => {
  const server = createMcpServer({
    api: fakeApi({
      exposureCheck: async () => {
        throw new Error('too many checks from this address; try again in an hour');
      },
    }),
    log: () => undefined,
  });

  const missing = await call(server, 'merovea_exposure_check');
  assert.equal(missing.result.isError, true);
  assert.match(missing.result.content[0].text, /requires the string argument "domain"/);

  const limited = await call(server, 'merovea_exposure_check', { domain: 'example.com' });
  assert.equal(limited.result.isError, true);
  assert.match(limited.result.content[0].text, /too many checks from this address/);
});
