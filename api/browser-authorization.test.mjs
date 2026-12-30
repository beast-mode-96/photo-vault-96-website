import test from "node:test";
import assert from "node:assert/strict";
import {createRequire} from "node:module";
const require=createRequire(import.meta.url);
require("../auth96.js");
const Shared96=require("../shared-96-auth.js");
const server="https://msr4096.com",username="test.user",action="delete",target="opaque-id";
test("browser default gate requires first-party WebAuthn and exact consumed receipt",async t=>{
 const originals=Object.fromEntries(["location","navigator","fetch"].map(k=>[k,Object.getOwnPropertyDescriptor(globalThis,k)]));
 t.after(()=>{for(const [key,d] of Object.entries(originals)){if(d)Object.defineProperty(globalThis,key,d);else delete globalThis[key];}});
 const set=(key,value)=>Object.defineProperty(globalThis,key,{value,writable:true,configurable:true});
 const storage=new Map();
 const store={getItem:k=>storage.get(k)??null,setItem:(k,v)=>storage.set(k,v)};
 store.setItem(Shared96.SHARED_SESSION_KEY,JSON.stringify({userId:username,deviceCredentialId:"remembered-not-proof"}));
 const calls=[];let issued,refused=false;
 set("navigator",{credentials:{get:async o=>{
  assert.equal(o.publicKey.rpId,"msr4096.com");assert.equal(o.publicKey.userVerification,"required");
  return {id:"synthetic",type:"public-key",response:{clientDataJSON:new Uint8Array([1]).buffer,
    authenticatorData:new Uint8Array([2]).buffer,signature:new Uint8Array([3]).buffer,userHandle:null}};
 }}});
 set("fetch",async (url,o)=>{
  calls.push(url);const b=JSON.parse(o.body);
  assert.equal(o.redirect,"error");assert.equal(o.credentials,"omit");
  if(url===server+"/api/fingerprint/auth/options"){
   assert.deepEqual(b,{username,action:"approve"});
   return Response.json({challenge:"AQ",allowCredentials:[{id:"AQ",transports:["internal"]}],rpId:"msr4096.com"});
  }
  if(url===server+"/api/fingerprint/auth/verify"){
   assert.equal(b.username,username);assert.equal(b.action,"approve");
   return Response.json({verified:!refused,gateToken:refused?null:"synthetic-proof"});
  }
  if(url===server+"/api/approval/app-approve"){
   assert.equal(b.gateToken,"synthetic-proof");assert.equal(b.target,target);issued=b;
   return Response.json({approved:true,app:b.app,action:b.action,digest:b.digest,approver:username,
    deviceBound:true,expires_in:60,approval_token:"synthetic-approval"});
  }
  assert.equal(url,"/api96/photo-vault/authorize");assert.equal(o.mode,"same-origin");
  assert.deepEqual(b,{username,action,target,token:"synthetic-approval"});
  return Response.json({consumed:true,app:issued.app,action,digest:issued.digest,approver:username,
    expires_at:Math.floor(Date.now()/1000)+60});
 });
 const input={action,target,requireServer:true,apiBase:server,storage:store,confirmLocal:()=>assert.fail("downgrade forbidden")};
 set("location",{protocol:"https:",hostname:"example.github.io"});
 assert.equal((await Shared96.requestApproval(input)).ok,false);assert.deepEqual(calls,[]);
 set("location",{protocol:"https:",hostname:"photo.msr4096.com"});
 assert.equal((await Shared96.requestApproval(input)).ok,true);
 assert.deepEqual(calls,[server+"/api/fingerprint/auth/options",server+"/api/fingerprint/auth/verify",
  server+"/api/approval/app-approve","/api96/photo-vault/authorize"]);
 calls.length=0;refused=true;
 assert.equal((await Shared96.requestApproval(input)).ok,false);
 assert.deepEqual(calls,[server+"/api/fingerprint/auth/options",server+"/api/fingerprint/auth/verify"]);
});
