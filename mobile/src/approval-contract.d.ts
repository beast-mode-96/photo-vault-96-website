export const ACTIONS: readonly string[];
export type ApprovalInput = {username:string;action:string;target:string};
export type GateProof = (request:{username:string;action:"approve"})=>Promise<string>;
/** Reviewed, bounded HTTPS POST transport. Must refuse redirects and non-success responses. */
export type ApprovalTransport = (url:string,body:Record<string,string>)=>Promise<unknown>;
export function authorizeFreshAction(input:ApprovalInput, deps?:{
  acquireGateProof?:GateProof;
  transport?:ApprovalTransport;
  digestHex?:(text:string)=>string|Promise<string>;
  now?:()=>number;
}):Promise<boolean>;
export function createLocalApprovalGate<T>(deps:{
  getActiveKey:()=>T|null;
  getBinding:()=>Promise<string|null>;
  readBiometricKey:()=>Promise<T|null>;
  requestPin:()=>Promise<string|null>;
  verifyPin:(pin:string)=>Promise<T|null>;
  sameKey:(a:T,b:T)=>boolean;
}):()=>Promise<boolean>;
