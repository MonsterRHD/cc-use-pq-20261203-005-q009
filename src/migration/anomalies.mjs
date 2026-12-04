import { identifier, iso, record, requireThat, text } from '../contracts/value.mjs';
import { parseScope } from '../observations/receipt.mjs';
import { scopeKey } from '../trust/policy.mjs';
import { activeCommitment } from './commitments.mjs';
import { migrationAssessment } from './assessment.mjs';

export function openVersionAnomaly(journal, request, at) {
  record(request, 'version-anomaly', ['id', 'operator', 'scope', 'owner']);
  identifier(request.id, 'version-anomaly.id');
  identifier(request.operator, 'version-anomaly.operator');
  identifier(request.owner, 'version-anomaly.owner');
  parseScope(request.scope);
  requireThat(!journal.latest('version-anomaly', request.id), 'anomaly_exists', '异常编号已使用');
  const commitment = activeCommitment(journal, request.scope, at, at);
  requireThat(commitment, 'no_commitment', '该终端组没有迁进承诺，不能登记版本异常');
  const current = migrationAssessment(journal, request.scope, at, at);
  requireThat(current.status === 'version_anomaly', 'no_version_anomaly',
    '只有双方均确认启用 TLS 1.3 而现场仍协商旧版时，才能登记版本异常');
  const subject = scopeKey(request.scope);
  let cursor = 0;
  for (let entries; (entries = journal.events('version-anomaly', undefined, at, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    const simultaneous = entries.find(({ subject: id, body }) =>
      body.subject === subject && !journal.latest('version-anomaly-close', id, at));
    requireThat(!simultaneous, 'anomaly_already_open', '该核验对象已有未处置的版本异常');
  }
  const snapshot = { at: iso(at), ...current };
  const event = journal.append('version-anomaly', request.id, at, { request, snapshot, subject });
  return { id: request.id, sequence: event.seq, snapshot };
}

function evidenceAfterOpening(journal, ids, openedAt) {
  return ids.every((id) => {
    const event = journal.observation(id);
    return event && event.body.capturedAt > openedAt;
  });
}

export function resolveVersionAnomaly(journal, request, at) {
  record(request, 'anomaly-closure', ['id', 'operator', 'decision', 'reason']);
  identifier(request.id, 'anomaly-closure.id');
  identifier(request.operator, 'anomaly-closure.operator');
  text(request.reason, 'anomaly-closure.reason', 240);
  requireThat(['recovered', 'closed'].includes(request.decision), 'invalid_choice', '处理结论无效');
  const origin = journal.latest('version-anomaly', request.id);
  requireThat(origin && !journal.latest('version-anomaly-close', request.id),
    'anomaly_unavailable', '没有待处置的版本异常');
  const { request: draft, snapshot } = origin.body;
  requireThat(request.operator === draft.owner, 'wrong_owner', '须由指定责任人处置');
  let evidenceIds = [];
  let recoveredVersion = null;
  if (request.decision === 'recovered') {
    // Recovery must be proven inside the same deployment phase. Evidence from a
    // later phase cannot close an anomaly that is still occurring here.
    const commitment = activeCommitment(journal, draft.scope, at, at);
    requireThat(commitment && commitment.id === snapshot.commitment, 'commitment_changed',
      '承诺已变化，不能按原异常恢复');
    const phase = commitment.phases.find((item) => item.id === snapshot.phase);
    requireThat(phase, 'commitment_changed', '原部署阶段已不在承诺中');
    const current = migrationAssessment(journal, draft.scope, at, at);
    requireThat(current.phase === snapshot.phase, 'phase_advanced',
      '不能用另一阶段的新协商把本阶段仍在发生的问题标成恢复');
    const candidates = current.evidenceIds ?? [];
    requireThat(current.status === 'migrated' && candidates.length,
      'recovery_not_confirmed', '须提供本阶段异常登记以后采集到的 TLS 1.3 协商证据');
    evidenceIds = candidates;
    recoveredVersion = current.observedVersion;
    // Every recovery observation must have arrived after the anomaly was opened.
    requireThat(evidenceAfterOpening(journal, evidenceIds, origin.at),
      'recovery_not_confirmed', '恢复证据的采集时间必须晚于异常登记');
  }
  const event = journal.append('version-anomaly-close', request.id, at,
    { request, anomalySequence: origin.seq, evidenceIds, recoveredVersion });
  return { id: request.id, sequence: event.seq, decision: request.decision, evidenceIds, recoveredVersion };
}

export function versionAnomalyStatus(journal, id, at) {
  const event = journal.latest('version-anomaly', id, at);
  requireThat(event, 'unknown_anomaly', '没有找到版本异常编号');
  const closed = journal.latest('version-anomaly-close', id, at);
  return {
    id,
    status: closed?.body.request.decision ?? 'open',
    owner: event.body.request.owner,
    openedAt: iso(event.at),
    snapshot: event.body.snapshot,
    closure: closed ? { at: iso(closed.at), ...closed.body } : null,
  };
}
