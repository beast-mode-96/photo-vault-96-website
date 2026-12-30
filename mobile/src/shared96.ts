// Shared 96 account descriptor for the mobile app. Remembered identity
// does not establish authentication or authorize protected operations.
import { requestFreshApproval, ProtectedAction, NativeApprovalDependencies } from './msr96';

export interface Shared96Session { userId: string; deviceCredentialId: string }
export interface Shared96AuditEntry { app: 'photo-vault-96'; at: string; action: string; approved: boolean; label: string }

export function sharedAuditEntry(action: string, approved: boolean, label: string): Shared96AuditEntry {
  return { app: 'photo-vault-96', at: new Date().toISOString(), action, approved, label };
}

export async function requestSharedApproval(
  action: ProtectedAction, target: string,
  session: Shared96Session | null, deps?: NativeApprovalDependencies,
): Promise<{ ok: boolean; label: string; audit: Shared96AuditEntry }> {
  if (!session?.userId || !session?.deviceCredentialId || !deps) {
    const label = '96 device verification is not available. Nothing was changed.';
    return { ok: false, label, audit: sharedAuditEntry(action, false, label) };
  }
  const ok = await requestFreshApproval(action, target, session.userId, deps);
  const label = ok ? 'Fresh 96 approval redeemed.' : '96 approval did not complete. Nothing was changed.';
  return { ok, label, audit: sharedAuditEntry(action, ok, label) };
}
