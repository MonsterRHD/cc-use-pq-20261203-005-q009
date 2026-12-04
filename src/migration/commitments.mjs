import { canonical, flag, identifier, iso, list, record, requireThat, utc } from '../contracts/value.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { binding, scopeKey } from '../trust/policy.mjs';
import { activePolicy } from '../operations/policy-review.mjs';

function parsePhase(raw, label) {
  record(raw, label, ['id', 'startAt']);
  identifier(raw.id, label + '.id');
  utc(raw.startAt, label + '.startAt');
  return raw;
}

export function parseCommitmentDraft(raw, label) {
  record(raw, label, ['scope', 'phases'], ['legacyRetain', 'legacyRetainUntil']);
  parseScope(raw.scope, label + '.scope');
  const phases = list(raw.phases, label + '.phases', parsePhase,
    { min: 2, max: 8, key: (phase) => phase.id });
  for (let index = 1; index < phases.length; index++) {
    requireThat(utc(phases[index].startAt) > utc(phases[index - 1].startAt),
      'invalid_phase', '部署阶段开始时间必须严格递增');
  }
  if (Object.hasOwn(raw, 'legacyRetain')) flag(raw.legacyRetain, label + '.legacyRetain');
  const legacyRetain = raw.legacyRetain === true;
  if (legacyRetain) {
    requireThat(Object.hasOwn(raw, 'legacyRetainUntil'), 'missing_field',
      '保留旧协议须给出原范围截止时间');
    const retainUntil = utc(raw.legacyRetainUntil, label + '.legacyRetainUntil');
    requireThat(retainUntil > utc(phases.at(-1).startAt), 'invalid_legacy_window',
      '旧协议保留期须晚于最终部署阶段开始时间');
  } else {
    requireThat(!Object.hasOwn(raw, 'legacyRetainUntil'), 'unexpected_field',
      '未保留旧协议时不能给出保留期');
  }
  return raw;
}

export function phaseAt(commitment, instant) {
  let active = null;
  for (const phase of commitment.phases) {
    if (utc(phase.startAt) <= instant) active = phase;
    else break;
  }
  return active;
}

export function legacyRetentionActive(commitment, instant) {
  return commitment.legacyRetain === true && instant < utc(commitment.legacyRetainUntil);
}

function requireScopeInPolicy(journal, scope, at) {
  const policy = activePolicy(journal, at, at);
  requireThat(binding(policy, scope), 'unknown_scope', '承诺对象不在现行政策登记的站点、服务与终端组中');
  return policy;
}

function openProposalForScope(journal, subject, at) {
  let cursor = 0;
  for (let entries; (entries = journal.events('migration-proposal', undefined, at, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    const match = entries.find((entry) => entry.body.subject === subject &&
      !journal.latest('migration-review', entry.subject, at));
    if (match) return match;
  }
  return null;
}

export function proposeCommitment(journal, request, at) {
  record(request, 'migration-proposal', ['id', 'operator', 'commitment']);
  identifier(request.id, 'migration-proposal.id');
  identifier(request.operator, 'migration-proposal.operator');
  parseCommitmentDraft(request.commitment, 'migration-proposal.commitment');
  const prior = journal.latest('migration-proposal', request.id);
  if (prior) {
    // Replay path: an identical proposal is being rebuilt from the journal.
    requireThat(canonical(prior.body.request) === canonical(request),
      'proposal_exists', '迁进提案编号已使用');
    return { sequence: prior.seq, id: request.id, subject: prior.body.subject,
      phases: request.commitment.phases };
  }
  const subject = scopeKey(request.commitment.scope);
  requireScopeInPolicy(journal, request.commitment.scope, at);
  requireThat(!journal.latest('migration-commitment', subject), 'commitment_exists',
    '该终端组已有获批的迁进承诺');
  requireThat(!openProposalForScope(journal, subject, at), 'proposal_already_open',
    '该终端组已有待审核的迁进提案');
  const event = journal.append('migration-proposal', request.id, at, { request, subject });
  return { sequence: event.seq, id: request.id, subject, phases: request.commitment.phases };
}

export function resolveCommitment(journal, request, at) {
  record(request, 'migration-review', ['id', 'operator', 'decision']);
  identifier(request.id, 'migration-review.id');
  identifier(request.operator, 'migration-review.operator');
  requireThat(['approve', 'reject'].includes(request.decision), 'invalid_choice', '审核只能批准或退回');
  const proposal = journal.latest('migration-proposal', request.id);
  requireThat(proposal, 'unknown_proposal', '没有此迁进提案');
  const existing = journal.latest('migration-review', request.id);
  if (existing) {
    // Replay path: the derived commitment already rebuilt this review, so the
    // paired migration-review event must not append a second time.
    requireThat(existing.body.request.decision === request.decision,
      'reviewed_proposal', '提案已审核且结论不一致');
    return {
      sequence: existing.seq, id: request.id, decision: request.decision,
      ...(existing.body.commitmentSequence ? { commitmentSequence: existing.body.commitmentSequence } : {}),
    };
  }
  requireThat(request.operator !== proposal.body.request.operator, 'same_operator',
    '提案者和审核者必须不同');
  let commitmentSequence = null;
  if (request.decision === 'approve') {
    const draft = proposal.body.request.commitment;
    requireScopeInPolicy(journal, draft.scope, at);
    requireThat(!journal.latest('migration-commitment', proposal.body.subject), 'commitment_exists',
      '该终端组已有获批的迁进承诺');
    const approved = journal.append('migration-commitment', proposal.body.subject, at, {
      id: request.id,
      operator: proposal.body.request.operator,
      commitment: draft,
      subject: proposal.body.subject,
      proposalSequence: proposal.seq,
      proposalRequest: proposal.body.request,
      reviewRequest: request,
      approvedAt: iso(at),
    });
    commitmentSequence = approved.seq;
  }
  const review = journal.append('migration-review', request.id, at,
    { request, proposalSequence: proposal.seq, commitmentSequence, proposalRequest: proposal.body.request });
  return {
    sequence: review.seq, id: request.id, decision: request.decision,
    ...(commitmentSequence ? { commitmentSequence } : {}),
  };
}

export function activeCommitment(journal, scope, instant, known = instant) {
  const event = journal.latest('migration-commitment', scopeKey(scope), known);
  if (!event) return null;
  return { event, id: event.body.id, ...event.body.commitment, approvedAt: event.body.approvedAt };
}

export function showCommitmentProposal(journal, id) {
  const event = journal.latest('migration-proposal', id);
  requireThat(event, 'unknown_proposal', '没有此迁进提案');
  const review = journal.latest('migration-review', id);
  return {
    sequence: event.seq, id, proposedAt: iso(event.at), ...event.body,
    resolution: review ? { sequence: review.seq, ...review.body.request, commitmentSequence: review.body.commitmentSequence } : null,
  };
}
