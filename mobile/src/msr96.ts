// Photo Vault 96 -> MSR 4096 fresh-approval client (mobile).
// Fail-closed when enabled: sensitive actions need a fresh server
// approval bound to action + target digest. Offline PIN/fingerprint
// unlock of the local vault is unchanged. No token is persisted.
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';

export const MSR96_API_BASE = 'https://msr4096.com';
export const PROTECTED_ACTIONS = ['delete', 'download', 'export', 'share', 'recovery', 'bulk-delete'] as const;
export type ProtectedAction = (typeof PROTECTED_ACTIONS)[number];

export function actionDigest(action: ProtectedAction, target: string, username: string): string {
  if (!PROTECTED_ACTIONS.includes(action)) throw new Error('Unknown protected action');
  return bytesToHex(sha256(new TextEncoder().encode(`photo-vault-96|${action}|${target || 'vault'}|${username || ''}`)));
}

type FetchImpl = typeof fetch;

export async function requestFreshApproval(
  action: ProtectedAction,
  target: string,
  username: string,
  sessionToken: string,
  fetchImpl: FetchImpl = fetch,
  apiBase: string = MSR96_API_BASE,
): Promise<boolean> {
  if (!username || !sessionToken) return false;
  const digest = actionDigest(action, target, username);
  try {
    const res = await fetchImpl(`${apiBase.replace(/\/$/, '')}/api/approval/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
      body: JSON.stringify({ username, action: `photo-vault-96:${action}`, target: target || 'vault', digest, app: 'photo-vault-96' }),
    });
    if (!res.ok) return false;
    const json: any = await res.json().catch(() => null);
    return json?.approved === true && (!json.digest || json.digest === digest);
  } catch {
    return false; // offline / server down: fail closed for sensitive actions
  }
}
