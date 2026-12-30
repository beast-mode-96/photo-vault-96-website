// Native MSR integration boundary. Real enrolled-device proof acquisition
// and a reviewed no-redirect HTTPS transport must be supplied by the native
// handoff implementation. Existing login sessions cannot approve mutations.
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import { authorizeFreshAction, GateProof, ApprovalTransport } from './approval-contract';

export const MSR96_API_BASE = 'https://msr4096.com';
export const PROTECTED_ACTIONS = ['delete','download','export','share','recovery','bulk-delete','approval-off','import'] as const;
export type ProtectedAction = (typeof PROTECTED_ACTIONS)[number];
export type NativeApprovalDependencies = { acquireGateProof: GateProof; transport: ApprovalTransport };

export function actionDigest(action: ProtectedAction, target: string, username: string): string {
  if (!PROTECTED_ACTIONS.includes(action) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target) ||
      !/^[a-z0-9][a-z0-9._-]{2,63}$/.test(username)) throw new Error('Invalid approval binding');
  return bytesToHex(sha256(new TextEncoder().encode(`photo-vault-96|${action}|${target}|${username}`)));
}

// Missing native proof/transport, wrong binding, offline, expiry or replay:
// fail closed. Do not treat this as a device enrollment implementation.
export async function requestFreshApproval(
  action: ProtectedAction, target: string, username: string, deps?: NativeApprovalDependencies,
): Promise<boolean> {
  return authorizeFreshAction({username,action,target},{
    ...deps,
    digestHex: text => bytesToHex(sha256(new TextEncoder().encode(text))),
  });
}
