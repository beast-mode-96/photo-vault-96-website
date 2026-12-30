/* Shared 96 auth client for Photo Vault 96.
   One login for every 96 app: no separate Photo Vault signup, account
   or gate. The shared 96 package owns the one device credential, fresh
   approval events and the shared audit record. Same keys and event
   shape as Meeting Notes 96, so both apps write one audit trail.
   Offline PIN unlock of the local vault is unchanged and is not an
   account. No secret is stored here. */
(function(root){
const SHARED_SESSION_KEY='shared96:session';
const SHARED_AUDIT_KEY='shared96:audit';
const APP='photo-vault-96';
function readSharedSession(storage){
  try{const s=JSON.parse(storage.getItem(SHARED_SESSION_KEY)||'null');
    if(!s||!s.userId||!s.deviceCredentialId)return null;return s}catch{return null}}
function recordSharedAudit(storage,entry){
  let audit=[];try{audit=JSON.parse(storage.getItem(SHARED_AUDIT_KEY)||'[]')}catch{}
  if(!Array.isArray(audit))audit=[];
  audit.push({app:APP,at:new Date().toISOString(),...entry});
  try{storage.setItem(SHARED_AUDIT_KEY,JSON.stringify(audit.slice(-500)))}catch{}
  return audit.length}
function sharedLoginUrl(authOrigin,returnUrl){
  if(!authOrigin)return null;
  return String(authOrigin).replace(/\/$/,'')+'/login?return='+encodeURIComponent(returnUrl)}
// A remembered account is not authentication. Each protected action still
// requires first-party WebAuthn user verification AND atomic relay redemption.
async function verifiedClient({apiBase,username,storage}){
  const location=root.location;
  if(!location||location.protocol!=="https:"||
    !(location.hostname==="msr4096.com"||location.hostname.endsWith(".msr4096.com"))||
    String(apiBase||"").replace(/\/$/,"")!=="https://msr4096.com"||!root.Auth96)
    throw new Error("First-party device confirmation is unavailable");
  const {createMsrIntegration}=await import("./api/msr-integration.mjs");
  const auth=root.Auth96.createClient({app:APP,apiBase:"https://msr4096.com",username,storage,
    fetchImpl:(url,options)=>root.fetch(url,{...options,redirect:"error",credentials:"omit",cache:"no-store"})});
  const msr=createMsrIntegration({username});
  return {async authorizeAction({action,target}){
    const gateToken=await auth.freshProof("approve");
    return msr.authorizeAction({action,target,gateToken});
  }};
}
async function receiptMatches(receipt,{username,action,target}){
  const {ALLOWED_ACTIONS}=await import("./api/msr-integration.mjs");
  if(!ALLOWED_ACTIONS.includes(action)||typeof target!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target))return false;
  const bytes=new TextEncoder().encode([APP,action,target,username].join("|"));
  const digest=[...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(v=>v.toString(16).padStart(2,"0")).join("");
  const now=Math.floor(Date.now()/1000);
  return receipt?.consumed===true&&receipt.app===APP&&receipt.action===action&&
    receipt.digest===digest&&receipt.approver===username&&Number.isSafeInteger(receipt.expires_at)&&
    receipt.expires_at>now&&receipt.expires_at<=now+120;
}
/* One fresh shared approval event for one sensitive action.
   requireServer: shared session + fresh server approval, fail closed.
   Otherwise the local confirm dialog (offline vault, approval off).
   Every decision is written to the shared audit record. */
async function requestApproval({action,target,requireServer,apiBase,storage,confirmLocal,clientFactory}={}){
  const session=storage?readSharedSession(storage):null;
  let ok=false,label='';
  if(requireServer){
    if(!session){label='Sign in once with 96 first. There is no separate Photo Vault login.'}
    else{try{const factory=clientFactory||verifiedClient;
      const username=session.userId;const boundTarget=target===undefined?'vault':target;
      const client=await factory({apiBase,username,storage});
      const receipt=await client.authorizeAction({action,target:boundTarget});
      if(!await receiptMatches(receipt,{username,action,target:boundTarget}))throw new Error("Authorization mismatch");
      ok=true;label='Fresh 96 approval redeemed.'}
      catch{label='96 approval did not complete. Nothing was changed.'}}
  }else{
    ok=confirmLocal?await confirmLocal(action)===true:false;
    label=ok?'Confirmed on this device.':'Cancelled on this device.'}
  if(storage)recordSharedAudit(storage,{action,approved:ok,label});
  return {ok,label,session}}
const api={SHARED_SESSION_KEY,SHARED_AUDIT_KEY,APP,readSharedSession,recordSharedAudit,sharedLoginUrl,requestApproval};
if(typeof module!=='undefined')module.exports=api;root.Shared96=api;
})(typeof window!=='undefined'?window:globalThis);
