import { createPublicKey, verify } from 'node:crypto';
import {
  base64url, canonical, fingerprint, identifier, list, record, requireThat, select, utc,
} from '../contracts/value.mjs';
import { binding, scopeKey, versions } from '../trust/policy.mjs';

const context = 'market-terminal-trust/capability/v1\n';
export const capabilityRoles = ['terminal', 'server'];

export function capabilityMessageFor(body) {
  return Buffer.from(context + canonical(body), 'utf8');
}

export function decodeCapabilityEnvelope(raw) {
  record(raw, 'envelope', ['body', 'signature']);
  const { body } = raw;
  record(body, 'body', ['id', 'observer', 'scope', 'service', 'phase', 'role',
    'versions', 'enabled', 'deployedAt']);
  identifier(body.id, 'body.id');
  identifier(body.observer, 'body.observer');
  record(body.scope, 'body.scope', ['site', 'service', 'profile']);
  for (const [key, value] of Object.entries(body.scope)) identifier(value, 'body.scope.' + key);
  requireThat(body.service === body.scope.service, 'invalid_capability',
    '能力说明的服务必须与其核验范围一致');
  identifier(body.phase, 'body.phase');
  select(body.role, capabilityRoles, 'body.role');
  list(body.versions, 'body.versions', (value) => select(value, versions, 'body.versions'));
  list(body.enabled, 'body.enabled', (value) => select(value, versions, 'body.enabled'));
  requireThat(body.enabled.every((version) => body.versions.includes(version)),
    'invalid_capability', '已启用版本必须属于支持版本');
  const deployedAt = utc(body.deployedAt, 'body.deployedAt');
  const signature = base64url(raw.signature, 'signature', 64);
  return { raw, body, deployedAt, signature, digest: fingerprint(raw) };
}

export function authenticateCapability(receipt, policy) {
  const { body } = receipt;
  const observer = policy.observers.get(body.observer);
  requireThat(observer?.sites.includes(body.scope.site), 'untrusted_observer', '采集方无此站点许可');
  const key = createPublicKey({ key: Buffer.from(observer.publicKey, 'base64url'), format: 'der', type: 'spki' });
  requireThat(verify(null, capabilityMessageFor(body), key, receipt.signature),
    'invalid_signature', '能力说明签名与登记公钥不匹配');
  const target = binding(policy, body.scope);
  requireThat(target, 'unknown_scope', '能力说明不属于已登记站点、服务和终端组');
  return target;
}

export function capabilitySubject(body) {
  return scopeKey(body.scope);
}
