import { day, iso, requireThat } from '../contracts/value.mjs';
import { scopeKey } from '../trust/policy.mjs';
import { activePolicy } from '../operations/policy-review.mjs';
import { selectedEvidence } from '../observations/inbox.mjs';
import {
  authenticateCapability, capabilitySubject, decodeCapabilityEnvelope,
} from './capability.mjs';
import { activeCommitment, legacyRetentionActive, phaseAt } from './commitments.mjs';

export function registerCapability(journal, request, at) {
  const receipt = decodeCapabilityEnvelope(request);
  const previous = journal.capability(receipt.body.id);
  if (previous) {
    requireThat(previous.body.identity.digest === receipt.digest,
      'capability_conflict', '能力说明编号已经绑定不同的来件');
    return { duplicate: true, sequence: previous.seq, ...previous.body.summary };
  }
  requireThat(receipt.deployedAt <= at, 'future_capability', '部署时间晚于登记时间');
  requireThat(at - receipt.deployedAt <= 30 * day, 'capability_too_old', '能力说明超过三十日归档窗口');
  const commitment = activeCommitment(journal, receipt.body.scope, receipt.deployedAt, at);
  requireThat(commitment, 'no_commitment', '该终端组没有覆盖此时刻的迁进承诺');
  requireThat(commitment.phases.some((phase) => phase.id === receipt.body.phase),
    'unknown_phase', '能力说明的部署阶段不在承诺中');
  requireThat(utcPhaseStart(commitment, receipt.body.phase) <= receipt.deployedAt,
    'phase_not_started', '能力说明的部署时间早于其声明阶段的开始时间');
  const policy = activePolicy(journal, receipt.deployedAt, at);
  authenticateCapability(receipt, policy);
  const identity = {
    id: receipt.body.id,
    observer: receipt.body.observer,
    scope: receipt.body.scope,
    phase: receipt.body.phase,
    role: receipt.body.role,
    deployedAt: iso(receipt.deployedAt),
    digest: receipt.digest,
  };
  const summary = { ...identity, policy: policy.id, recordedAt: iso(at) };
  const event = journal.append('capability', capabilitySubject(receipt.body), at, {
    receipt: receipt.raw,
    deployedAt: receipt.deployedAt,
    policyId: policy.id,
    identity,
    summary,
  });
  return { duplicate: false, sequence: event.seq, ...summary };
}

function utcPhaseStart(commitment, phaseId) {
  const phase = commitment.phases.find((item) => item.id === phaseId);
  return Date.parse(phase.startAt);
}

function capabilityEvents(journal, subject, known) {
  const events = [];
  let cursor = 0;
  for (let entries; (entries = journal.events('capability', subject, known, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    events.push(...entries);
  }
  return events;
}

function effectiveStatements(journal, subject, phaseId, known) {
  const chosen = new Map();
  for (const event of capabilityEvents(journal, subject, known)) {
    const { body } = event;
    if (body.identity.phase !== phaseId) continue;
    const role = body.identity.role;
    const incumbent = chosen.get(role);
    if (!incumbent || body.deployedAt > incumbent.body.deployedAt ||
      (body.deployedAt === incumbent.body.deployedAt && event.seq > incumbent.seq)) {
      chosen.set(role, event);
    }
  }
  return chosen;
}

function showCapability(event) {
  const { body } = event;
  const statement = body.receipt.body;
  return {
    id: body.identity.id,
    observer: body.identity.observer,
    phase: body.identity.phase,
    role: body.identity.role,
    deployedAt: iso(body.deployedAt),
    versions: statement.versions,
    enabled: statement.enabled,
    sequence: event.seq,
  };
}

function inPhaseRecords(records, phaseStart) {
  return records.filter(({ receipt }) => Date.parse(receipt.body.capturedAt) >= phaseStart);
}

function versionOf(receipt) {
  return receipt.body.reply.kind === 'handshake' ? receipt.body.reply.tlsVersion : null;
}

export function migrationAssessment(journal, scope, instant, known = instant) {
  const commitment = activeCommitment(journal, scope, instant, known);
  const subject = scopeKey(scope);
  const base = { scope, at: iso(instant), knownAt: iso(known) };
  if (!commitment) return { ...base, commitment: null, status: 'no_commitment' };
  const phase = phaseAt(commitment, instant);
  const policy = activePolicy(journal, instant, known);
  const records = selectedEvidence(journal, scope, policy.id, instant, known);
  const phaseStart = Date.parse(phase.startAt);
  const phaseRecords = inPhaseRecords(records, phaseStart);
  const statements = effectiveStatements(journal, subject, phase.id, known);
  const terminal = statements.get('terminal');
  const server = statements.get('server');
  const view = {
    ...base,
    commitment: commitment.id,
    phase: phase.id,
    legacyRetain: commitment.legacyRetain === true,
    legacyRetainUntil: commitment.legacyRetainUntil ?? null,
    capabilities: {
      terminal: terminal ? showCapability(terminal) : null,
      server: server ? showCapability(server) : null,
    },
  };

  if (legacyRetentionActive(commitment, instant)) {
    return { ...view, status: 'legacy_retained', evidenceIds: phaseRecords.map(identifierOf).sort() };
  }

  const enablesNew = (event) => event.body.receipt.body.enabled.includes('TLSv1.3');
  const missingSide = [];
  if (!terminal) missingSide.push('terminal');
  if (!server) missingSide.push('server');
  const enabledBoth = Boolean(terminal && server && enablesNew(terminal) && enablesNew(server));
  if (!enabledBoth) {
    return {
      ...view,
      status: 'capability_pending',
      missingSide,
      evidenceIds: phaseRecords.map(identifierOf).sort(),
      observedVersion: negotiatedVersion(phaseRecords),
    };
  }

  const handshakes = phaseRecords.filter(({ receipt }) => receipt.body.reply.kind === 'handshake');
  if (!handshakes.length) {
    return { ...view, status: 'upgrade_unconfirmed', reason: 'no_in_phase_handshake' };
  }
  const versionsObserved = [...new Set(handshakes.map(({ receipt }) => versionOf(receipt)))].sort();
  if (versionsObserved.length > 1) {
    return {
      ...view,
      status: 'negotiation_conflict',
      observedVersions: versionsObserved,
      evidenceIds: handshakes.map(identifierOf).sort(),
    };
  }
  const evidenceIds = handshakes.map(identifierOf).sort();
  const observedVersion = versionsObserved[0];
  if (observedVersion === 'TLSv1.3') {
    return { ...view, status: 'migrated', observedVersion, evidenceIds };
  }
  return { ...view, status: 'version_anomaly', observedVersion, evidenceIds };
}

function negotiatedVersion(records) {
  const handshakes = records.filter(({ receipt }) => receipt.body.reply.kind === 'handshake');
  if (!handshakes.length) return null;
  const versionsObserved = [...new Set(handshakes.map(({ receipt }) => versionOf(receipt)))].sort();
  return versionsObserved.length === 1 ? versionsObserved[0] : versionsObserved;
}

function identifierOf({ receipt }) {
  return receipt.body.id;
}

export function capabilityLedger(journal, scope, known) {
  const subject = scopeKey(scope);
  const events = capabilityEvents(journal, subject, known);
  return events.map(showCapability).sort((left, right) =>
    left.phase.localeCompare(right.phase) || left.role.localeCompare(right.role) ||
    left.deployedAt.localeCompare(right.deployedAt) || left.sequence - right.sequence);
}
