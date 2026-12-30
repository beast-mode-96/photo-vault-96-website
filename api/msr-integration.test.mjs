import test from "node:test";
import assert from "node:assert/strict";
import {createClient,PRODUCT} from "./client.mjs";
import {ALLOWED_ACTIONS} from "./msr-integration.mjs";
const action=ALLOWED_ACTIONS[0],target="opaque-id-123",username="test.user";
const input={action,target,gateToken:"synthetic-proof"};
const ok=body=>({ok:true,json:async()=>body});
const response=b=>({approved:true,app:PRODUCT.id,action:b.action,digest:b.digest,approver:username,deviceBound:true,expires_in:120,approval_token:"synthetic-token"});
test("bound app approval; descriptor is not a mutation",async()=>{
 const c=createClient({username,fetchImpl:async(url,o)=>{
  assert.equal(url,"https://msr4096.com/api/approval/app-approve");assert.equal(o.redirect,"error");
  const b=JSON.parse(o.body);assert.deepEqual(Object.keys(b).sort(),["action","app","digest","gateToken","target","username"].sort());
  assert.equal(b.app,PRODUCT.id);assert.equal(b.target,target);return ok(response(b));
 }});
 assert.equal((await c.msr.requestApproval(input)).approval_token,"synthetic-token");
});
test("wrong action, target, or absent proof never sends",async()=>{
 const c=createClient({username,fetchImpl:()=>assert.fail("unexpected network")});
 for(const b of [{...input,action:"unknown"},{...input,target:"file|data"},{...input,gateToken:""}])await assert.rejects(c.msr.requestApproval(b));
});
test("binding and device/TTL mismatches fail closed",async()=>{
 for(const override of [{app:"other"},{digest:undefined},{deviceBound:false},{expires_in:121},{approval_token:""}]){
  const c=createClient({username,fetchImpl:async(_,o)=>ok({...response(JSON.parse(o.body)),...override})});
  await assert.rejects(c.msr.requestApproval(input));
 }
});
test("check is not approval and sends no gate token",async()=>{
 const c=createClient({username,fetchImpl:async(url,o)=>{
  assert.equal(url,"https://msr4096.com/api96/fresh-approval/check");
  const b=JSON.parse(o.body);assert.equal("gateToken" in b,false);return ok({ok:true,approved:false,product:b.product,action:b.action,digest:b.digest});
 }});
 assert.equal((await c.msr.checkApproval(input)).approved,false);
});
test("sealed validation refuses extra fields before transmission",async()=>{
 const b64=n=>Buffer.alloc(n).toString("base64url");
 const env={product:PRODUCT.id,version:1,record_id:"record-id-0123456",account_ref:"account-ref-0123456",suite_id:"96-NEON-1",epoch:1,size_bucket:1024,ciphertext:b64(1052),wrapped_dek_owner:b64(60),wrapped_dek_recovery:null,created_minute:1};
 let calls=0;
 const c=createClient({username,fetchImpl:async(url,o)=>{calls++;assert.equal(url,"https://msr4096.com/api96/sealed/validate");assert.deepEqual(JSON.parse(o.body),{product:PRODUCT.id,envelope:env});return ok({ok:true,product:PRODUCT.id,stored:false,decryptableByServer:false});}});
 await assert.rejects(c.msr.validateServerEnvelope({...env,plaintext:"forbidden"}));
 assert.equal(calls,0);assert.equal((await c.msr.validateServerEnvelope(env)).stored,false);assert.equal(calls,1);
});

test("authorizeAction requests fresh approval, then consumes via the fixed same-origin relay",async()=>{
 let calls=0, bound;
 const c=createClient({username,fetchImpl:async(url,o)=>{
  calls++;const b=JSON.parse(o.body);
  assert.equal(o.redirect,"error");assert.equal(o.credentials,"omit");
  if(calls===1){assert.equal(url,"https://msr4096.com/api/approval/app-approve");bound=b;return ok(response(b));}
  assert.equal(url,"/api96/photo-vault/authorize");assert.equal(o.mode,"same-origin");
  assert.deepEqual(b,{username,action,target,token:"synthetic-token"});
  assert.equal("Authorization" in o.headers,false);
  return ok({consumed:true,app:PRODUCT.id,action,digest:bound.digest,approver:username,expires_at:Math.floor(Date.now()/1000)+60});
 }});
 const receipt=await c.msr.authorizeAction(input);
 assert.equal(calls,2);assert.equal(receipt.consumed,true);
 assert.equal("approval_token" in receipt,false);assert.equal("token" in receipt,false);
 assert.equal(Object.isFrozen(receipt),true);
});
test("authorizeAction never calls the relay if fresh proof or approval is refused",async()=>{
 let calls=0;
 const c=createClient({username,fetchImpl:async()=>{calls++;return ok({approved:false});}});
 await assert.rejects(c.msr.authorizeAction({...input,gateToken:""}));
 assert.equal(calls,0);await assert.rejects(c.msr.authorizeAction(input));assert.equal(calls,1);
});
test("authorizeAction rejects replay/refusal, binding and expiry mismatches, and relay outages without retry",async()=>{
 for(const override of [{consumed:false},{digest:"0".repeat(64)},{app:"other"},{action:"share"},{approver:"other"},{expires_at:0},{expires_at:Math.floor(Date.now()/1000)+121}]){
  let calls=0,bound;
  const c=createClient({username,fetchImpl:async(_,o)=>{
   calls++;if(calls===1){bound=JSON.parse(o.body);return ok(response(bound));}
   return ok({consumed:true,app:PRODUCT.id,action,digest:bound.digest,approver:username,expires_at:Math.floor(Date.now()/1000)+60,...override});
  }});
  await assert.rejects(c.msr.authorizeAction(input));assert.equal(calls,2);
 }
 for(const reject of [()=>({ok:false}),()=>{throw Error("offline");}]){
  let calls=0;
  const c=createClient({username,fetchImpl:async(_,o)=>++calls===1?ok(response(JSON.parse(o.body))):reject()});
  await assert.rejects(c.msr.authorizeAction(input));assert.equal(calls,2);
 }
});
