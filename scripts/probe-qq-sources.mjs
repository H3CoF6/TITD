#!/usr/bin/env node
/**
 * 探测 QQ 官网版本配置的两个数据源，输出 markdown 表格。
 *
 * 目的：确认 GitHub Actions runner 从美国出口访问时，哪个源能拿到最新版本。
 *
 *   node scripts/probe-qq-sources.mjs            # 打印报告
 *   node scripts/probe-qq-sources.mjs --out x.md # 另存一份
 *
 * 每个源重复 `--rounds` 次（默认 5），记录 HTTP 状态、`server` 头、
 * `last-modified`、解析出的 IP 与各平台版本号。不写任何业务文件。
 */

import { appendFileSync, writeFileSync } from 'node:fs';
import { lookup } from 'node:dns/promises';

const SOURCES = [
  {
    name: 'main',
    url: 'https://qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json',
  },
  {
    name: 'proxy',
    url: 'https://im.qq.com/proxy/domain/qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json',
  },
  {
    name: 'windowsConfig.js',
    url: 'https://qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/windowsConfig.js',
  },
  {
    name: 'proxy/windowsConfig.js',
    url: 'https://im.qq.com/proxy/domain/qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/windowsConfig.js',
  },
];

const args = process.argv.slice(2);
const roundsArg = args.indexOf('--rounds');
const ROUNDS = roundsArg >= 0 ? Number.parseInt(args[roundsArg + 1], 10) || 5 : 5;
const outArg = args.indexOf('--out');
const OUT = outArg >= 0 ? args[outArg + 1] : null;

const UA = 'WeQ-version-watch/1.0 (+https://github.com/weq-devs/WeQ)';

/** 从 JSON 或 `var params = {...}` 形式里取出 Windows 版本号。 */
function parseVersion(name, text) {
  if (name.endsWith('.js')) {
    const m = text.match(/"version"\s*:\s*"([^"]+)"/);
    return m ? m[1] : null;
  }
  try {
    const json = JSON.parse(text);
    return json?.Windows?.version ?? null;
  } catch {
    return null;
  }
}

async function resolveIps(hostname) {
  try {
    const records = await lookup(hostname, { all: true });
    return [...new Set(records.map((r) => r.address))].join(', ');
  } catch (error) {
    return `resolve failed: ${error instanceof Error ? error.message : error}`;
  }
}

async function probe(source) {
  const started = Date.now();
  try {
    const res = await fetch(source.url, {
      headers: { 'user-agent': UA, 'cache-control': 'no-cache' },
      signal: AbortSignal.timeout(30_000),
    });
    const text = await res.text();
    return {
      ok: res.ok,
      status: res.status,
      server: res.headers.get('server') ?? '',
      lastModified: res.headers.get('last-modified') ?? '',
      age: res.headers.get('age') ?? '',
      serverIp: res.headers.get('x-serverip') ?? '',
      version: parseVersion(source.name, text),
      bytes: text.length,
      ms: Date.now() - started,
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      error: error instanceof Error ? error.message : String(error),
      ms: Date.now() - started,
    };
  }
}

function egressIp() {
  // 尽量拿公网出口 IP；拿不到不影响探测本身。
  const candidates = ['https://api.ipify.org', 'https://ifconfig.me/ip'];
  return (async () => {
    for (const url of candidates) {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
        if (res.ok) return (await res.text()).trim();
      } catch {
        // 换下一个
      }
    }
    return 'unknown';
  })();
}

async function main() {
  const hostIp = await resolveIps('qq-web.cdn-go.cn');
  const outIp = await egressIp();
  const rows = [];

  for (const source of SOURCES) {
    const results = [];
    for (let i = 0; i < ROUNDS; i += 1) results.push(await probe(source));
    const versions = [
      ...new Set(results.map((r) => (r.version ?? (r.ok ? '(no version)' : `ERR ${r.status}`)))),
    ];
    const okCount = results.filter((r) => r.ok).length;
    rows.push({
      source: source.name,
      ok: `${okCount}/${results.length}`,
      versions: versions.join(' / '),
      server: [...new Set(results.map((r) => r.server).filter(Boolean))].join(' / ') || '-',
      lastModified: [...new Set(results.map((r) => r.lastModified).filter(Boolean))].join(' / ') || '-',
      serverIp: [...new Set(results.map((r) => r.serverIp).filter(Boolean))].join(' / ') || '-',
      ms: `${Math.min(...results.map((r) => r.ms))}-${Math.max(...results.map((r) => r.ms))}`,
      errors: [...new Set(results.map((r) => r.error).filter(Boolean))].join('; ') || '-',
    });
  }

  const header = [
    `- runner: \`${process.env.RUNNER_NAME ?? 'local'}\` / ${process.env.RUNNER_OS ?? process.platform}`,
    `- region: ${process.env.RUNNER_REGION ?? 'unknown'}`,
    `- egress IP: ${outIp}`,
    `- qq-web.cdn-go.cn 解析到: ${hostIp}`,
    `- 每源请求 ${ROUNDS} 次`,
  ].join('\n');

  const table = [
    '| 源 | 成功 | 版本 | server | last-modified | x-serverip | 耗时(ms) | 错误 |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
    ...rows.map(
      (r) =>
        `| ${r.source} | ${r.ok} | ${r.versions} | ${r.server} | ${r.lastModified} | ${r.serverIp} | ${r.ms} | ${r.errors} |`,
    ),
  ].join('\n');

  const report = `${header}\n\n${table}\n`;
  process.stdout.write(report);

  if (OUT) writeFileSync(OUT, report);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${report}\n`);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
