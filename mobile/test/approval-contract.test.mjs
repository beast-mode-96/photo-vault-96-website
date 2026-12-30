import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {createRequire} from "node:module";
import {readFileSync} from "node:fs";
const require=createRequire(import.meta.url);
const {authorizeFreshAction,createLocalApprovalGate}=require("../src/approval-contract.js");
const username="test.user",action="delete",target="opaque-id",app="photo-vault-96";
const input={username,action,target};
const digestHex=text=>createHash("sha256").update(text).digest("hex");
const digest=digestHex([app,action,target,username].join("|"));
const now=()=>1700000000000;
const proof={approved:true,app,action,digest,approver:username,deviceBound:true,expires_in:60,approval_token:"synthetic-approval"};
const receipt={consumed:true,app,action,digest,approver:username,expires_at:1700000060};

test("native contract obtains a fresh proof and redeems one exact action",async()=>{
 let calls=0;
 const deps={digestHex,now,acquireGateProof:async p=>{assert.deepEqual(p,{username,action:"approve"});return "synthetic-gate";},
  transport:async(url,b)=>{
   calls++;
   if(calls===1){assert.equal(url,"https://msr4096.com/api/approval/app-approve");
    assert.deepEqual(b,{app,action,target,username,digest,gateToken:"synthetic-gate"});return proof;}
   assert.equal(url,"https://msr4096.com/api96/photo-vault/authorize");
   assert.deepEqual(b,{username,action,target,token:"synthetic-approval"});return receipt;
  }};
 assert.equal(await authorizeFreshAction(input,deps),true);assert.equal(calls,2);
});
test("missing or refused proof, invalid action and target never transmit",async()=>{
 const deps={digestHex,now,acquireGateProof:async()=>null,transport:()=>assert.fail("unexpected request")};
 assert.equal(await authorizeFreshAction(input,deps),false);
 assert.equal(await authorizeFreshAction(input,{digestHex,now}),false);
 for(const b of [{...input,action:"unlock"},{...input,target:"personal file.jpg"},{...input,username:"invalid user"}])
   assert.equal(await authorizeFreshAction(b,{...deps,acquireGateProof:()=>assert.fail("unexpected proof")}),false);
});
test("verification-only or mismatched approvals are never redeemed",async()=>{
 for(const bad of [{approved:false},{app:"other"},{digest:"0".repeat(64)},{deviceBound:false},{expires_in:121},{approval_token:""}]){
  let calls=0;
  assert.equal(await authorizeFreshAction(input,{digestHex,now,acquireGateProof:async()=>"gate",transport:async()=>{calls++;return {...proof,...bad}}}),false);
  assert.equal(calls,1);
 }
});
test("replay, wrong receipt, expiry and transport failure deny without retry",async()=>{
 for(const bad of [{consumed:false},{digest:"0".repeat(64)},{approver:"other"},{action:"share"},{expires_at:1700000000},{expires_at:1700000121},null]){
  let calls=0;
  const transport=async()=>{if(++calls===1)return proof;if(!bad)throw Error("offline");return {...receipt,...bad};};
  assert.equal(await authorizeFreshAction(input,{digestHex,now,acquireGateProof:async()=>"gate",transport}),false);
  assert.equal(calls,2);
 }
});
const key=new Uint8Array([1,2,3]);
const makeGate=(override={})=>createLocalApprovalGate({getActiveKey:()=>key,getBinding:async()=>null,
 readBiometricKey:()=>assert.fail("unexpected biometric"),requestPin:async()=>"12345678",verifyPin:async()=>new Uint8Array(key),
 sameKey:(a,b)=>Buffer.from(a).equals(Buffer.from(b)),...override});
test("PIN-only local gate requires fresh PIN and exact current key",async()=>{
 assert.equal(await makeGate()(),true);
 assert.equal(await makeGate({requestPin:async()=>null,verifyPin:()=>assert.fail("cancelled")})(),false);
 assert.equal(await makeGate({verifyPin:async()=>new Uint8Array([9])})(),false);
 assert.equal(await makeGate({getActiveKey:()=>null,requestPin:()=>assert.fail("locked")})(),false);
});
test("biometric gate does not silently downgrade to PIN on failure",async()=>{
 for(const readBiometricKey of [async()=>null,async()=>{throw Error("cancelled")},async()=>new Uint8Array([9])]){
  assert.equal(await makeGate({getBinding:async()=>"1",readBiometricKey,requestPin:()=>assert.fail("downgrade")})(),false);
 }
 assert.equal(await makeGate({getBinding:async()=>{throw Error("storage")},requestPin:()=>assert.fail("downgrade")})(),false);
 assert.equal(await makeGate({getBinding:async()=>"1",readBiometricKey:async()=>new Uint8Array(key)})(),true);
});
test("concurrent requests and a lock during confirmation cannot authorize",async()=>{
 let active=key,resolve;
 const gate=makeGate({getActiveKey:()=>active,requestPin:()=>new Promise(r=>{resolve=r})});
 const pending=gate();
 await new Promise(r=>setImmediate(r));
 assert.equal(await gate(),false);
 active=null;resolve("12345678");
 assert.equal(await pending,false);
});
test("mobile UI uses the new fresh local gate, not unlocked-session approval",()=>{
 const appSource=readFileSync(new URL("../App.tsx",import.meta.url),"utf8");
 assert.match(appSource,/createLocalApprovalGate<Uint8Array>/);
 assert.match(appSource,/finishApprovalPin\(null\)/);
 assert.match(appSource,/pv96-lockout/);
 assert.doesNotMatch(appSource,/return !!kekRef\.current; \/\/ PIN-only/);
 assert.match(appSource,/MSR 4096 online authorization is not connected on mobile yet/);
});
