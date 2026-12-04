import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  anchors, capabilityEnvelope, keyId, observation, policy, reply, scopes, signer, time,
} from './lab.mjs';

const temporary = mkdtempSync(join(tmpdir(), 'market-terminal-example-'));
const database = join(temporary, 'trust.sqlite');
const west = signer();
const east = signer();

function call(command, request, minute) {
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning',
    'bin/trust.mjs', '--db', database, '--at', time(minute), command],
  { input: JSON.stringify(request), encoding: 'utf8', timeout: 5000 });
  if (run.status !== 0) throw new Error(`${command}: ${run.stderr || run.error}`);
  return JSON.parse(run.stdout);
}

try {
  call('initialize', policy(west, east), 0);
  call('ingest', west.envelope(observation('west-newer', 2)), 2);
  call('ingest', west.envelope(observation('west-compatible', 3, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  })), 3);
  const baseline = call('fleet', { site: 'market-west' }, 4);
  assert.equal(baseline.allUsable, true);
  call('maintenance-book', {
    id: 'maintenance-a', operator: 'planner', start: time(5), end: time(20),
    targets: [{ scope: scopes.current, expectedLeaf: keyId('renewed') }],
  }, 4);
  const newChain = reply('renewed');
  const captured = west.envelope(observation('new-proof', 6, { reply: newChain }));
  call('ingest', captured, 6);
  const resolved = call('maintenance-close', { id: 'maintenance-a', operator: 'reviewer', decision: 'complete' }, 7);
  assert.deepEqual(resolved.targets[0].evidence, ['new-proof']);

  const later = reply('near-expiry');
  later.chain[1].notAfter = time(15);
  call('ingest', west.envelope(observation('short-chain', 8, { reply: later })), 8);
  const uncertain = call('readiness', { scope: scopes.current }, 15);
  assert.equal(uncertain.kind, 'clock_uncertain');
  const historical = call('readiness', { scope: scopes.current, reference: time(7) }, 15);
  assert.deepEqual(historical.evidenceIds, ['new-proof']);
  const eastern = call('readiness', { scope: scopes.annex }, 15);
  assert.equal(eastern.kind, 'missing');

  // TLS 1.3 迁进：先登记带部署阶段的迁进承诺，再入账终端与服务两侧的本地合成能力说明。
  const commitmentId = 'migrate-west-current';
  call('migration-propose', {
    id: commitmentId, operator: 'planner',
    commitment: {
      scope: scopes.current,
      phases: [{ id: 'pilot', startAt: time(16) }, { id: 'cutover', startAt: time(40) }],
    },
  }, 15);
  call('migration-resolve', { id: commitmentId, operator: 'reviewer', decision: 'approve' }, 16);

  // 只有终端一侧证明时，不能把旧版协商记成已确认的版本异常。
  call('capability-ingest', capabilityEnvelope(west, 'm-cap-terminal', {
    phase: 'pilot', role: 'terminal', deployedAt: time(17), enabled: ['TLSv1.2', 'TLSv1.3'],
  }), 17);
  call('ingest', west.envelope(observation('m-old-handshake', 18, {
    reply: reply('migration-old-leaf', { tlsVersion: 'TLSv1.2' }),
  })), 18);
  const pending = call('migration', { scope: scopes.current }, 19);
  assert.equal(pending.status, 'capability_pending');
  assert.deepEqual(pending.missingSide, ['server']);
  let blocked = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning',
    'bin/trust.mjs', '--db', database, '--at', time(19), 'anomaly-open'],
  { input: JSON.stringify({ id: 'm-incident', operator: 'desk', owner: 'network', scope: scopes.current }),
    encoding: 'utf8', timeout: 5000 });
  assert.equal(blocked.status, 2);
  assert.equal(JSON.parse(blocked.stderr).error, 'no_version_anomaly');

  // 服务侧能力说明到齐，双方均确认启用 TLS 1.3 而现场仍协商 TLS 1.2，才可办理异常。
  call('capability-ingest', capabilityEnvelope(west, 'm-cap-server', {
    phase: 'pilot', role: 'server', deployedAt: time(19), enabled: ['TLSv1.3'],
  }), 19);
  const anomalous = call('migration', { scope: scopes.current }, 20);
  assert.equal(anomalous.status, 'version_anomaly');
  call('anomaly-open',
    { id: 'm-incident', operator: 'desk', owner: 'network', scope: scopes.current }, 20);

  // 同阶段晚到的 TLS 1.3 合格协商确认恢复。
  call('ingest', west.envelope(observation('m-new-handshake', 22, {
    reply: reply('migration-new-leaf', { tlsVersion: 'TLSv1.3' }),
  })), 22);
  const closure = call('anomaly-resolve',
    { id: 'm-incident', operator: 'network', decision: 'recovered', reason: '现场已协商 TLS 1.3' }, 23);
  assert.deepEqual(closure.evidenceIds, ['m-new-handshake']);
  assert.equal(call('migration', { scope: scopes.current }, 23).status, 'migrated');

  // 经批准保留 TLS 1.2 的旧终端组在原范围内继续使用，不会被升级组的流程影响。
  const legacyId = 'retain-west-older';
  call('migration-propose', {
    id: legacyId, operator: 'planner',
    commitment: {
      scope: scopes.older,
      phases: [{ id: 'pilot', startAt: time(16) }, { id: 'cutover', startAt: time(40) }],
      legacyRetain: true, legacyRetainUntil: time(120),
    },
  }, 24);
  call('migration-resolve', { id: legacyId, operator: 'reviewer', decision: 'approve' }, 25);
  for (const role of ['terminal', 'server']) {
    call('capability-ingest', capabilityEnvelope(west, 'legacy-cap-' + role, {
      scope: scopes.older, phase: 'pilot', role, deployedAt: time(26),
      enabled: ['TLSv1.2', 'TLSv1.3'],
    }), 26);
  }
  const retained = call('migration', { scope: scopes.older }, 27);
  assert.equal(retained.status, 'legacy_retained');
  const migrationFleet = call('migration-fleet', {}, 27);
  assert.equal(migrationFleet.counts.legacy_retained, 1);
  assert.equal(migrationFleet.counts.migrated >= 1, true);

  const verified = call('verify', {}, 28);
  assert.equal(verified.sequence > 7, true);
  console.log(JSON.stringify({
    westUsableGroups: baseline.counts.safe, renewal: resolved.decision,
    clockBoundary: uncertain.kind, isolatedSite: eastern.kind,
    migration: anomalous.status, recoveredAs: closure.decision,
    legacyScope: retained.status, fleetCounts: migrationFleet.counts,
    verifiedEvents: verified.sequence,
  }));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
