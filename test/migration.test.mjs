import assert from 'node:assert/strict';
import test from 'node:test';
import { TerminalTrust } from '../src/application.mjs';
import {
  anchors, at, capabilityEnvelope, clone, commitment, observation, policy,
  reply, scopes, signer, time,
} from '../examples/lab.mjs';

function fixture(t) {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const west = signer();
  const east = signer();
  const initial = policy(west, east);
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));
  const ingest = (body, received, observer = west) => command('ingest', observer.envelope(body), received);
  const approve = (id = 'migrate-current', operator = 'reviewer', minute = 2) =>
    command('migration-resolve', { id, operator, decision: 'approve' }, minute);
  command('initialize', initial, 0);
  return { app, command, ingest, approve, west, east, initial };
}

function pilotCommitment(scope = scopes.current, changes = {}) {
  return commitment('migrate-' + scope.profile, scope, changes);
}

test('migration needs both phase-scoped capability statements before old negotiation is an anomaly', (t) => {
  const env = fixture(t);
  const draft = pilotCommitment();
  const proposal = env.command('migration-propose', draft, 1);
  assert.equal(proposal.subject, 'market-west/appointments/current');
  assert.throws(() => env.approve(proposal.id, 'planner', 2), { code: 'same_operator' });
  env.approve(proposal.id, 'reviewer', 2);

  // Observation while the group is still in the pilot phase.
  env.ingest(observation('pilot-tls12', 12, {
    reply: reply('pilot-leaf', { tlsVersion: 'TLSv1.2' }),
  }), 13);

  // Only the terminal side has proven TLS 1.3: not yet a confirmed anomaly.
  env.command('capability-ingest', capabilityEnvelope(env.west, 'cap-term', {
    phase: 'pilot', role: 'terminal', enabled: ['TLSv1.2', 'TLSv1.3'],
  }), 13);
  const oneSide = env.command('migration', { scope: scopes.current }, 14);
  assert.equal(oneSide.status, 'capability_pending');
  assert.deepEqual(oneSide.missingSide, ['server']);
  assert.throws(() => env.command('anomaly-open',
    { id: 'incident', operator: 'desk', owner: 'network', scope: scopes.current }, 14),
  { code: 'no_version_anomaly' });

  // Server capability arrives, now both sides prove TLS 1.3 in the same phase.
  env.command('capability-ingest', capabilityEnvelope(env.west, 'cap-srv', {
    phase: 'pilot', role: 'server', enabled: ['TLSv1.3'],
  }), 14);
  const confirmed = env.command('migration', { scope: scopes.current }, 15);
  assert.equal(confirmed.status, 'version_anomaly');
  assert.equal(confirmed.observedVersion, 'TLSv1.2');
  assert.equal(confirmed.capabilities.server.enabled[0], 'TLSv1.3');

  const incident = env.command('anomaly-open',
    { id: 'incident', operator: 'desk', owner: 'network', scope: scopes.current }, 15);
  assert.equal(incident.snapshot.status, 'version_anomaly');
  assert.throws(() => env.command('anomaly-open',
    { id: 'duplicate', operator: 'desk', owner: 'network', scope: scopes.current }, 16),
  { code: 'anomaly_already_open' });

  // A fresh TLS 1.3 negotiation inside the same phase clears the anomaly.
  env.ingest(observation('pilot-tls13', 17, { reply: reply('pilot-new', { tlsVersion: 'TLSv1.3' }) }), 17);
  assert.throws(() => env.command('anomaly-resolve',
    { id: 'incident', operator: 'desk', decision: 'recovered', reason: '未由责任人办理' }, 18),
  { code: 'wrong_owner' });
  const recovered = env.command('anomaly-resolve',
    { id: 'incident', operator: 'network', decision: 'recovered', reason: '现场重新协商到 TLS 1.3' }, 18);
  assert.deepEqual(recovered.evidenceIds, ['pilot-tls13']);
  assert.equal(env.command('migration', { scope: scopes.current }, 18).status, 'migrated');
  assert.equal(env.command('anomaly', { id: 'incident' }, 18).status, 'recovered');
});

test('a later deployment phase cannot mark an earlier-phase anomaly as recovered', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'cap-pilot-' + role, {
      phase: 'pilot', role, enabled: ['TLSv1.3'],
    }), 12);
  }
  env.ingest(observation('pilot-old', 13, {
    reply: reply('pilot-leaf', { tlsVersion: 'TLSv1.2' }),
  }), 13);
  env.command('anomaly-open',
    { id: 'stuck', operator: 'desk', owner: 'network', scope: scopes.current }, 14);

  // New statements and TLS 1.3 evidence belong to the cutover phase only.
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'cap-cut-' + role, {
      phase: 'cutover', role, deployedAt: time(31), enabled: ['TLSv1.3'],
    }), 32);
  }
  env.ingest(observation('cutover-new', 32, { reply: reply('cut-leaf', { tlsVersion: 'TLSv1.3' }) }), 32);
  assert.throws(() => env.command('anomaly-resolve',
    { id: 'stuck', operator: 'network', decision: 'recovered', reason: '新阶段已恢复' }, 33),
  { code: 'phase_advanced' });
  // Closing without recovery is still permitted.
  const closed = env.command('anomaly-resolve',
    { id: 'stuck', operator: 'network', decision: 'closed', reason: '转下一阶段专项跟进' }, 33);
  assert.equal(closed.decision, 'closed');
  assert.deepEqual(closed.evidenceIds, []);
});

test('legacy retention keeps the old protocol in scope but never grants another group a permanent exemption', (t) => {
  const env = fixture(t);
  const legacy = pilotCommitment(scopes.older, {
    legacyRetain: true, legacyRetainUntil: time(120),
  });
  legacy.id = 'migrate-older';
  const proposal = env.command('migration-propose', legacy, 1);
  env.command('migration-resolve', { id: proposal.id, operator: 'reviewer', decision: 'approve' }, 2);

  // The upgraded group gets its own commitment; the legacy exemption never transfers to it.
  const current = env.command('migration-propose', pilotCommitment(), 3);
  env.command('migration-resolve', { id: current.id, operator: 'reviewer', decision: 'approve' }, 4);

  // Even with both capability statements on, an approved retained group keeps
  // using TLS 1.2 inside its retention window and cannot raise an anomaly.
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'old-cap-' + role, {
      scope: scopes.older, phase: 'pilot', role, enabled: ['TLSv1.2', 'TLSv1.3'],
    }), 12);
  }
  // The current group's own commitment treats its TLS 1.2 use as an anomaly,
  // regardless of the older group's approved exemption.
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'cur-cap-' + role, {
      phase: 'pilot', role, enabled: ['TLSv1.3'],
    }), 15);
  }
  env.ingest(observation('cur-old', 16, { reply: reply('cur-leaf', { tlsVersion: 'TLSv1.2' }) }), 16);
  assert.equal(env.command('migration', { scope: scopes.current }, 17).status, 'version_anomaly');
  env.ingest(observation('older-kept', 18, {
    scope: scopes.older,
    reply: reply('legacy-leaf', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  }), 18);
  const retained = env.command('migration', { scope: scopes.older }, 19);
  assert.equal(retained.status, 'legacy_retained');
  assert.throws(() => env.command('anomaly-open',
    { id: 'retained-incident', operator: 'desk', owner: 'network', scope: scopes.older }, 19),
  { code: 'no_version_anomaly' });

  // The exemption is bounded: once the retention window ends it no longer applies.
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'cut-cap-' + role, {
      scope: scopes.older, phase: 'cutover', role, deployedAt: time(31),
      enabled: ['TLSv1.3'],
    }), 32);
  }
  env.ingest(observation('older-still-old', 33, {
    scope: scopes.older,
    reply: reply('legacy-leaf-late', { anchor: anchors.legacy, tlsVersion: 'TLSv1.2' }),
  }), 33);
  const expired = env.command('migration', { scope: scopes.older, reference: time(121) }, 121);
  assert.notEqual(expired.status, 'legacy_retained');
  assert.equal(expired.status, 'version_anomaly');
});

test('capability statements are bound to observer, phase start and the registered scope', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);

  // A statement for an undeclared phase is rejected.
  assert.throws(() => env.command('capability-ingest', capabilityEnvelope(env.west, 'bad-phase', {
    phase: 'retirement', role: 'terminal',
  }), 12), { code: 'unknown_phase' });

  // Deployment before the phase started cannot be registered.
  assert.throws(() => env.command('capability-ingest', capabilityEnvelope(env.west, 'early', {
    phase: 'pilot', role: 'terminal', deployedAt: time(9),
  }), 12), { code: 'phase_not_started' });

  // The eastern observer has no jurisdiction over the western site.
  assert.throws(() => env.command('capability-ingest', capabilityEnvelope(env.east, 'wrong-site', {
    phase: 'pilot', role: 'terminal', observer: 'desk-east',
  }), 12), { code: 'untrusted_observer' });

  // Tampering with the body invalidates the signature.
  const envelope = capabilityEnvelope(env.west, 'tampered', { phase: 'pilot', role: 'terminal' });
  envelope.body.enabled = ['TLSv1.2'];
  assert.throws(() => env.command('capability-ingest', envelope, 12), { code: 'invalid_signature' });

  // Without a commitment there is nowhere to attach capability evidence.
  const loose = new TerminalTrust(':memory:');
  t.after(() => loose.close());
  loose.execute('initialize', env.initial, at(0));
  assert.throws(() => loose.execute('capability-ingest',
    capabilityEnvelope(env.west, 'orphan', { phase: 'pilot', role: 'terminal' }), at(12)),
  { code: 'no_commitment' });
});

test('capability statements outside the viewed phase do not confirm the new version', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);

  // Pilot gets only a terminal statement and an old TLS 1.2 negotiation.
  env.command('capability-ingest', capabilityEnvelope(env.west, 'pilot-term', {
    phase: 'pilot', role: 'terminal', enabled: ['TLSv1.3'],
  }), 12);
  env.ingest(observation('pilot-old-again', 13, {
    reply: reply('pilot-leaf2', { tlsVersion: 'TLSv1.2' }),
  }), 13);
  // Cutover capability statements arrive later and never backfill the pilot phase.
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'cut-' + role, {
      phase: 'cutover', role, deployedAt: time(31), enabled: ['TLSv1.3'],
    }), 32);
  }

  const pilot = env.command('migration', { scope: scopes.current }, 15);
  assert.equal(pilot.phase, 'pilot');
  assert.equal(pilot.status, 'capability_pending');
  assert.deepEqual(pilot.missingSide, ['server']);

  // A historical view stays tied to the information known at that time.
  const historical = env.command('migration',
    { scope: scopes.current, reference: time(15), knownAt: time(15) }, 40);
  assert.equal(historical.status, 'capability_pending');

  // Moving into cutover, the late pilot TLS 1.2 observation is out of phase and
  // cannot by itself make or clear a cutover anomaly.
  const cutover = env.command('migration', { scope: scopes.current, reference: time(33), knownAt: time(33) }, 40);
  assert.equal(cutover.phase, 'cutover');
  assert.equal(cutover.status, 'upgrade_unconfirmed');
  assert.equal(cutover.reason, 'no_in_phase_handshake');
});

test('idempotent statements, single commitments and replay keep the journal internally consistent', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);

  // Only one approved commitment per scope.
  const duplicate = pilotCommitment();
  duplicate.id = 'plan-current-duplicate';
  assert.throws(() => env.command('migration-propose', duplicate, 3),
    { code: 'commitment_exists' });

  // Rejected proposals do not create a commitment and can be re-proposed.
  const rejected = pilotCommitment(scopes.older);
  rejected.id = 'plan-older-rejected';
  rejected.commitment.scope = scopes.older;
  const rejectedProposal = env.command('migration-propose', rejected, 4);
  env.command('migration-resolve',
    { id: rejectedProposal.id, operator: 'reviewer', decision: 'reject' }, 5);
  assert.equal(env.command('commitment', { id: rejectedProposal.id }, 6).resolution.decision, 'reject');
  const retry = pilotCommitment(scopes.older);
  retry.id = 'plan-older-retry';
  const retryProposal = env.command('migration-propose', retry, 7);
  env.command('migration-resolve',
    { id: retryProposal.id, operator: 'reviewer', decision: 'approve' }, 9);

  // Capability statements are idempotent: an exact retransmission keeps the same record.
  const envelope = capabilityEnvelope(env.west, 'once', { phase: 'pilot', role: 'terminal' });
  const first = env.command('capability-ingest', envelope, 12);
  assert.equal(first.duplicate, false);
  const again = env.command('capability-ingest', clone(envelope), 14);
  assert.equal(again.duplicate, true);
  assert.equal(again.sequence, first.sequence);

  const head = env.command('verify', {}, 20);
  assert.equal(head.sequence > 6, true);
  const page = env.command('audit', { after: 0, limit: 50 }, 20);
  const kinds = page.items.map(({ kind }) => kind);
  assert.equal(kinds.includes('migration-commitment'), true);
  assert.equal(kinds.includes('capability'), true);
});

test('same-capture mixed TLS versions are a negotiation conflict, not a confirmed anomaly', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'mix-cap-' + role, {
      phase: 'pilot', role, enabled: ['TLSv1.3'],
    }), 12);
  }
  env.ingest(observation('mix-old', 13, { reply: reply('mix-leaf-old', { tlsVersion: 'TLSv1.2' }) }), 13);
  env.ingest(observation('mix-new', 13, { reply: reply('mix-leaf-new', { tlsVersion: 'TLSv1.3' }) }), 14);
  const view = env.command('migration', { scope: scopes.current }, 15);
  assert.equal(view.status, 'negotiation_conflict');
  assert.deepEqual(view.observedVersions, ['TLSv1.2', 'TLSv1.3']);
  assert.throws(() => env.command('anomaly-open',
    { id: 'mix-incident', operator: 'desk', owner: 'network', scope: scopes.current }, 15),
  { code: 'no_version_anomaly' });
});

test('fleet summarizes migration status while unobserved groups remain uncommitted', (t) => {
  const env = fixture(t);
  const proposal = env.command('migration-propose', pilotCommitment(), 1);
  env.approve(proposal.id, 'reviewer', 2);
  for (const role of ['terminal', 'server']) {
    env.command('capability-ingest', capabilityEnvelope(env.west, 'fleet-cap-' + role, {
      phase: 'pilot', role, enabled: ['TLSv1.3'],
    }), 12);
  }
  env.ingest(observation('fleet-old', 13, {
    reply: reply('fleet-leaf', { tlsVersion: 'TLSv1.2' }),
  }), 13);
  const view = env.command('migration-fleet', {}, 14);
  const byProfile = Object.fromEntries(view.decisions.map((item) =>
    [item.scope.site + '/' + item.scope.profile, item.status]));
  assert.equal(byProfile['market-west/current'], 'version_anomaly');
  assert.equal(byProfile['market-west/older'], 'no_commitment');
  assert.equal(byProfile['market-east/current'], 'no_commitment');
  assert.equal(view.counts.version_anomaly, 1);
  assert.equal(view.counts.no_commitment, 2);
  const filtered = env.command('migration-fleet', { profile: 'older' }, 14);
  assert.equal(filtered.decisions.length, 1);
});
