// Shared 96 auth interface for Photo Vault 96 (mobile).
// One login for every 96 app: no separate Photo Vault signup or gate.
// Same session/audit shape as Meeting Notes 96 and the web client
// (public/shared-96-auth.js). Offline PIN/fingerprint unlock of the
// local vault is unchanged and is not an account.
import { requestFreshApproval, ProtectedAction } from './msr96';

export interface Shared96Session { userId: string; deviceCredentialId: string }
export interface Shared96AuditEntry { app: 'photo-vault-96'; at: string; action: string; approved: boolean; label: string }

export function sharedAuditEntry(action: string, approved: boolean, label: string): Shared96AuditEntry {
  return { app: 'photo-vault-96', at: new Date().toISOString(), action, approved, label };
}

/** One fresh shared approval event; fail closed without a session/token. */
export async function requestSharedApproval(
  action: ProtectedAction, target: string,
  session: Shared96Session | null, sessionToken: string,
): Promise<{ ok: boolean; label: string; audit: Shared96AuditEntry }> {
  if (!session?.userId || !session?.deviceCredentialId || !sessionToken) {
    const label = 'Sign in once with 96 first. There is no separate Photo Vault login.';
    return { ok: false, label, audit: sharedAuditEntry(action, false, label) };
  }
  const ok = await requestFreshApproval(action, target, session.userId, sessionToken);
  const label = ok ? 'Fresh 96 approval given.' : '96 approval did not complete. Nothing was changed.';
  return { ok, label, audit: sharedAuditEntry(action, ok, label) };
}
