// Native Photo Vault approval contracts. No credentials or media stored.
const APP = "photo-vault-96";
const MSR = "https://msr4096.com";
const ACTIONS = Object.freeze(["delete","download","export","share","recovery","bulk-delete","approval-off","import"]);
const USER = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const TARGET = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const tokenOk = t=>typeof t==="string"&&t.length>0&&t.length<=4096;

// Requires a reviewed native transport that refuses redirects (including 307/308).
// No default fetch, arbitrary endpoint, cached login/session proof or retry.
async function authorizeFreshAction({username,action,target}, {acquireGateProof,transport,digestHex,now=Date.now}={}){
  try{
    if(typeof username!=="string"||typeof target!=="string"||
       !USER.test(username)||!ACTIONS.includes(action)||!TARGET.test(target)||
       typeof acquireGateProof!=="function"||typeof transport!=="function"||typeof digestHex!=="function")return false;
    const digest=await digestHex([APP,action,target,username].join("|"));
    if(typeof digest!=="string"||!/^[a-f0-9]{64}$/.test(digest))return false;
    const gateToken=await acquireGateProof({username,action:"approve"});
    if(!tokenOk(gateToken))return false;
    const proof=await transport(MSR+"/api/approval/app-approve",{
      app:APP,action,target,username,digest,gateToken
    });
    if(proof?.approved!==true||proof.app!==APP||proof.action!==action||
       proof.digest!==digest||proof.approver!==username||proof.deviceBound!==true||
       !Number.isSafeInteger(proof.expires_in)||proof.expires_in<1||proof.expires_in>120||
       !tokenOk(proof.approval_token))return false;
    const receipt=await transport(MSR+"/api96/photo-vault/authorize",{
      username,action,target,token:proof.approval_token
    });
    const current=Math.floor(now()/1000);
    return receipt?.consumed===true&&receipt.app===APP&&receipt.action===action&&
      receipt.digest===digest&&receipt.approver===username&&Number.isSafeInteger(receipt.expires_at)&&
      receipt.expires_at>current&&receipt.expires_at<=current+120;
  }catch{return false;}
}

// Local device confirmation is separate from MSR authorization. A prior
// unlocked session is never sufficient; errors or locked/replaced keys deny.
function createLocalApprovalGate({getActiveKey,getBinding,readBiometricKey,requestPin,verifyPin,sameKey}){
  let pending=false;
  return async function freshApproval(){
    const key=getActiveKey();
    if(!key||pending)return false;
    pending=true;
    try{
      const binding=await getBinding();
      if(getActiveKey()!==key)return false;
      let matches=false;
      if(binding==="1"){
        const confirmed=await readBiometricKey();
        matches=!!confirmed&&sameKey(key,confirmed);
      }else if(binding===null){
        const pin=await requestPin();
        if(typeof pin!=="string"||!pin||getActiveKey()!==key)return false;
        const confirmed=await verifyPin(pin);
        matches=!!confirmed&&sameKey(key,confirmed);
      }else{return false;}
      return matches&&getActiveKey()===key;
    }catch{return false;}finally{pending=false;}
  };
}

module.exports={authorizeFreshAction,createLocalApprovalGate,ACTIONS};
