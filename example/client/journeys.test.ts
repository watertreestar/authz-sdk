import { test, expect } from "bun:test";
import { createHash, createHmac, createPublicKey, verify, generateKeyPairSync, sign, randomUUID } from "node:crypto";
const base = process.env.EXAMPLE_URL!;
const ca = await Bun.file(process.env.EXAMPLE_CA!).text();
const admin = "Basic " + btoa("admin:admin-password");
const client = "Basic " + btoa("example-client:example-client-secret");
const future = () => new Date(Date.now() + 3600000).toISOString();
async function request(path: string, data?: any, status = 200, authorization = admin, method?: string) {
  const response = await fetch(base + path, { method: method ?? (data === undefined ? "GET" : "POST"), headers: { authorization, "content-type": "application/json" }, body: data === undefined ? undefined : JSON.stringify(data), redirect: "manual", tls: { ca } });
  const text = await response.text();
  expect(response.status, `${path}: ${text}`).toBe(status);
  return text ? JSON.parse(text) : null;
}
async function form(path: string, values: Record<string,string>, auth = client, cookie = "") {
 return fetch(base + path, { method: "POST", headers: { authorization: auth, cookie, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(values), redirect: "manual", tls: { ca } });
}
async function oidcLogin() {
 const login = await fetch(base + "/login", {method:"POST",headers:{authorization:"Basic "+btoa("alice:alice-password")},tls:{ca}});
 expect(login.status).toBe(204);const cookie=login.headers.get("set-cookie")!.split(";")[0];
 const verifier="v".repeat(43), challenge=createHash("sha256").update(verifier).digest("base64url");
 const query=new URLSearchParams({client_id:"example-client",redirect_uri:"https://client.example/callback",response_type:"code",scope:"openid profile email",state:" state & ",nonce:" nonce ",code_challenge:challenge,code_challenge_method:"S256",consent:"approve"});
 const auth=await fetch(base+"/authorize?"+query,{headers:{cookie},redirect:"manual",tls:{ca}});expect(auth.status).toBe(302);
 const callback=new URL(auth.headers.get("location")!);expect(callback.searchParams.get("state")).toBe(" state & ");
 const values={grant_type:"authorization_code",code:callback.searchParams.get("code")!,code_verifier:verifier,redirect_uri:"https://client.example/callback"};
 const wrong=await form("/token",{...values,code_verifier:"x".repeat(43)});expect(wrong.status).toBe(400);
 const token=await form("/token",values);expect(token.status).toBe(200);expect(token.headers.get("cache-control")).toBe("no-store");
 const tokens=await token.json() as any;
 const replay=await form("/token",values);expect(replay.status).toBe(400);
 return {tokens,cookie};
}

test("OIDC discovery/JWKS/login/PKCE/UserInfo/revoke/logout through real HTTPS",async()=>{
 const discovery=await request("/.well-known/openid-configuration",undefined,200,"");
 expect(discovery.issuer).toBe(base);
 const {tokens,cookie}=await oidcLogin();const jwks=await request("/jwks",undefined,200,"");
 const [head,payload,signature]=tokens.id_token.split(".");const header=JSON.parse(Buffer.from(head,"base64url").toString());
 const jwk=jwks.keys.find((k:any)=>k.kid===header.kid);
 expect(verify("RSA-SHA256",Buffer.from(head+"."+payload),createPublicKey({key:jwk,format:"jwk"}),Buffer.from(signature,"base64url"))).toBe(true);
 const claims=JSON.parse(Buffer.from(payload,"base64url").toString());expect(claims.nonce).toBe(" nonce ");
 const ui=await request("/userinfo",undefined,200,"Bearer "+tokens.access_token);expect(ui.sub).toBe(claims.sub);expect(ui.password).toBeUndefined();
 await request("/userinfo",undefined,401,"Bearer "+tokens.id_token);
 let response=await form("/introspect",{token:tokens.access_token});expect((await response.json() as any).active).toBe(true);
 await request("/admin/faults/commit",{});
 response=await form("/revoke",{token:tokens.access_token});expect(response.status).toBe(503);
 response=await form("/introspect",{token:tokens.access_token});expect((await response.json() as any).active).toBe(true);
 response=await form("/revoke",{token:tokens.access_token});expect(response.status).toBe(200);
 response=await form("/introspect",{token:tokens.access_token});expect(await response.json()).toEqual({active:false});
 await request("/userinfo",undefined,401,"Bearer "+tokens.access_token);
 const fresh=await oidcLogin();
 await request("/admin/faults/commit",{});
 const logout={id_token_hint:fresh.tokens.id_token,client_id:"example-client",post_logout_redirect_uri:"https://client.example/logged-out",state:"logout & state"};
 response=await form("/logout",logout,"",fresh.cookie);expect(response.status).toBe(503);expect(response.headers.get("location")).toBeNull();
 await request("/userinfo",undefined,200,"Bearer "+fresh.tokens.access_token);
 response=await form("/logout",logout,"",fresh.cookie);expect(response.status).toBe(303);expect(new URL(response.headers.get("location")!).searchParams.get("state")).toBe("logout & state");
 await request("/userinfo",undefined,401,"Bearer "+fresh.tokens.access_token);
});

test("account/password/API key credential lifecycle persists across requests",async()=>{
 await request("/admin/accounts",{id:"alice",tenant_id:"acme"});
 await request("/admin/passwords",{ID:"pwd",TenantID:"acme",AccountID:"alice",Identifier:"Alice@Example.com",Password:"correct-password"});
 await request("/password/login",{TenantID:"acme",Identifier:"alice@example.com",Password:"wrong"},401,"");
 expect((await request("/password/login",{TenantID:"acme",Identifier:"alice@example.com",Password:"correct-password"},200,"")).subject).toBe("alice");
 const key=await request("/admin/api-keys",{ID:"api1",TenantID:"acme",SubjectID:"worker"});
 const call=()=>fetch(base+"/api/jobs",{headers:{"X-Tenant":"acme","X-API-Key":key.api_key},tls:{ca}});
 expect((await call()).status).toBe(200);
 await request("/admin/credentials/api1/revoke",{});expect((await call()).status).toBe(401);
 await request("/admin/accounts/acme/alice/status",{Status:"suspended"});
 await request("/password/login",{TenantID:"acme",Identifier:"alice@example.com",Password:"correct-password"},401,"");
 const audit=JSON.stringify(await request("/admin/audit"));expect(audit).not.toContain("correct-password");expect(audit).not.toContain(key.api_key);
});

test("tenant RBAC/ABAC/entitlements, project isolation, role cycles and app installation",async()=>{
 await request("/admin/tenants",{id:"acme",name:"ACME"});
 await request("/admin/projects",{id:"p1",tenant_id:"acme",name:"One"});
 await request("/admin/entitlements",{TenantID:"acme",Module:"reporting"});
 await request("/admin/roles",{id:"analyst",tenant_id:"acme",name:"Analyst",modules:["reporting"],policies:[{permission:"report:export",effect:"deny",conditions:[{attribute:"resource.region",operator:"prefix",values:["blocked"]}]}]});
 await request("/admin/assignments",{tenant_id:"acme",project_id:"p1",subject_type:"user",subject_id:"alice",role_id:"analyst"});
 const check=(project:string,region:string,tenant="acme")=>request("/admin/authorize",{Subject:{Type:"user",ID:"alice",TenantID:"acme"},Permission:"report:export",Resource:{Kind:"report",ID:"r1",TenantID:tenant,ProjectID:project,Attributes:{region}}});
 expect((await check("p1","east")).Effect).not.toBe("deny");expect((await check("p1","blocked-secret")).Effect).toBe("deny");expect((await check("p2","east")).Effect).toBe("deny");expect((await check("p1","east","other")).Effect).toBe("deny");
 await request("/admin/roles",{id:"analyst",tenant_id:"acme",name:"Analyst",parent_ids:["analyst"]},400);
 await request("/admin/assignments",{tenant_id:"acme",subject_type:"user",subject_id:"expired",role_id:"analyst",expires_at:new Date(Date.now()-1000).toISOString()});expect((await request("/admin/authorize",{Subject:{Type:"user",ID:"expired",TenantID:"acme"},Permission:"report:read",Resource:{Kind:"report",ID:"r1",TenantID:"acme"}})).Effect).toBe("deny");
 const plan=await request("/admin/registry/revocation-plan",{Current:["base","reporting"],Remove:["base"],Force:false});expect(plan.conflicts.length).toBeGreaterThan(0);
 await request("/admin/apps",{id:"analytics",provider_tenant_id:"platform",name:"Analytics",requested_scopes:["report:read"],allowed_audiences:["reports-api"]});
 const install={tenant_id:"acme",app_id:"analytics",service_subject_id:"svc",approved_scopes:["report:read"],audiences:["reports-api"],projects:["p1"],installed_by:"admin"};
 await request("/admin/installations",install,400);await request("/admin/apps/analytics/publish",{});await request("/admin/installations",install);
 expect((await request("/admin/installations/acme/analytics/client")).enabled).toBe(true);
 await request("/admin/installations/acme/analytics/status",{Status:"suspended"});expect((await request("/admin/installations/acme/analytics/client")).enabled).toBe(false);await request("/admin/installations/acme/analytics/status",{Status:"active"});
 await request("/admin/installations/acme/analytics/uninstall",{});await request("/admin/installations/acme/analytics/client",undefined,400);
});

test("refresh rotation CAS, concurrent winner, replay revokes family",async()=>{
 const issued=await request("/admin/refresh-families",{Subject:{type:"user",id:"alice",tenant_id:"acme"},ClientID:"web",Audience:["api"]});
 const candidate={Token:issued.token,ExpectedVersion:issued.version};
 const responses=await Promise.all([0,1].map(()=>fetch(base+"/admin/refresh-families/rotate",{method:"POST",headers:{authorization:admin,"content-type":"application/json"},body:JSON.stringify(candidate),tls:{ca}})));
 expect(responses.map(r=>r.status).sort()).toEqual([200,400]);
 const winner=await responses.find(r=>r.status===200)!.json() as any;
 const reused=await request("/admin/refresh-families/rotate",{Token:issued.token,ExpectedVersion:winner.version});expect(reused.outcome).toBe("reuse_detected");expect(reused.token).toBe("");
 await request("/admin/refresh-families/rotate",{Token:winner.token,ExpectedVersion:reused.version},400);
});

test("relationship schema/tuples/caveats and resource selector",async()=>{
 await request("/admin/relationship/schema",{tenant_id:"acme",object_types:[{name:"user"},{name:"document",relations:[{name:"viewer",allowed_subjects:[{type:"user"}]}],permissions:[{name:"view",rewrite:{kind:"relation",relation:"viewer"}}]}],caveats:[{name:"corp",conditions:[{key:"network",type:"string",operator:"in",string_values:["corp","vpn"]}]}]});
 const tuple={tenant_id:"acme",resource:{type:"document",id:"doc1"},relation:"viewer",subject:{type:"user",id:"alice"},caveat:"corp"};
 await request("/admin/relationship/tuples",tuple);await request("/admin/relationship/tuples",tuple,400);
 const check={tenant_id:"acme",resource:tuple.resource,relation:"view",subject:tuple.subject,context:{network:"corp"}};
 expect((await request("/admin/relationship/check",check)).allowed).toBe(true);
 expect((await request("/admin/relationship/check",{...check,context:{network:"internet"}})).allowed).toBe(false);
 expect((await request("/admin/resources/match",{Selector:{TenantIDs:["acme"],ProjectIDs:["p1"]},Resource:{TenantID:"other",ProjectID:"p1",ID:"doc1"}})).allowed).toBe(false);
});

test("delegation approval, bounded access, revocation",async()=>{
 const actor={Type:"service",ID:"gateway",TenantID:"acme"},subject={Type:"user",ID:"alice",TenantID:"acme"};
 await request("/admin/delegations",{id:"delegation1",tenant_id:"acme",mode:"restricted",actor,subject,scopes:["order:read"],audiences:["orders-api"],resources:{ProjectIDs:["p1"]},expires_at:future(),approval:{required:true}});
 await request("/admin/delegations/delegation1/approve",{});await request("/admin/delegations/delegation1/activate",{});
 const check={ID:"delegation1",Audience:"orders-api",Actor:actor,Subject:subject,Scopes:["order:read"],Resource:{TenantID:"acme",ProjectID:"p1"}};
 await request("/admin/delegation/check",check);await request("/admin/delegation/check",{...check,Scopes:["order:write"]},400);
 await request("/admin/delegations/delegation1/revoke",{});await request("/admin/delegation/check",check,400);
});

test("compliance retention legal hold, export artifact and deletion execution",async()=>{
 await request("/admin/compliance/retention",{id:"retention1",tenant_id:"acme",resource_types:["audit"],retention:86400000000000,action:"anonymize"});
 const old=new Date(Date.now()-172800000).toISOString();
 const effects=await request("/admin/compliance/retention/retention1/execute",[{TenantID:"acme",ResourceType:"audit",ResourceID:"old",CreatedAt:old},{TenantID:"acme",ResourceType:"audit",ResourceID:"held",CreatedAt:old,LegalHold:true}]);expect(effects.length).toBe(1);
 await request("/admin/profiles/acme/alice",{name:"Alice",email:"alice@example.test"});
 await request("/admin/compliance/exports",{id:"export1",tenant_id:"acme",subject_id:"alice",scopes:[{resource_type:"profile"}],format:"json",expires_at:future()});
 await request("/admin/compliance/exports/export1/fail",{});await request("/admin/compliance/exports/export1/retry",{});
 const exported=await request("/admin/compliance/exports/export1/execute",{});expect(exported.compliance_exports[0].status).toBe("completed");expect((await request("/admin/compliance/artifacts/export1")).name).toBe("Alice");
 await request("/admin/compliance/deletions",{id:"deletion1",tenant_id:"acme",subject_id:"alice",scopes:[{resource_type:"profile"}],expires_at:future()});
 await request("/admin/compliance/deletions/deletion1/approve",{});const deleted=await request("/admin/compliance/deletions/deletion1/execute",{});expect(deleted.privacy_deletions[0].status).toBe("completed");await request("/admin/profiles/acme/alice",undefined,400);expect((await request("/admin/compliance/artifacts/export1")).name).toBe("Alice");
});

function totp(secret:string,offset=0){const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits="";for(const c of secret)bits+=alphabet.indexOf(c).toString(2).padStart(5,"0");const key=Buffer.from(bits.match(/.{8}/g)!.map(b=>parseInt(b,2)));const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+offset));const h=createHmac("sha1",key).update(counter).digest();const o=h[h.length-1]&15;return ((h.readUInt32BE(o)&0x7fffffff)%1000000).toString().padStart(6,"0")}
test("TOTP enrollment verifies actual client-generated code and rejects replay",async()=>{
 const enrollment=await request("/admin/mfa/totp",{id:"totp1",tenant_id:"acme",account_id:"alice"});const code=totp(enrollment.secret);
 await request("/admin/mfa/totp1/activate",{Code:code});await request("/admin/mfa/totp1/verify",{Code:code},400);
});

test("rotation workflow retention and failure retry",async()=>{
 await request("/admin/rotations",{id:"rotation1",tenant_id:"acme",kind:"pepper",scheduled_at:new Date(Date.now()-1000).toISOString(),retain_until:future(),total_records:1});
 await request("/admin/rotations/rotation1/begin",{});
 await request("/admin/rotations/rotation1/prepared",{NewKeyID:"v2",OldKeyIDs:["v1"]});
 await request("/admin/rotations/rotation1/activated",{});
 await request("/admin/rotations/rotation1/migrate",{Migrated:1,Failed:0,NextBatch:0});
 await request("/admin/rotations/rotation1/complete",{},400);
 await request("/admin/rotations",{id:"rotation2",issuer:base,kind:"signing_key",scheduled_at:new Date(Date.now()-1000).toISOString(),retain_until:future()});
 await request("/admin/rotations/rotation2/begin",{});await request("/admin/rotations/rotation2/fail",{});
 const retry=await request("/admin/rotations/rotation2/retry",{});expect(retry.state.plans.find((p:any)=>p.id==="rotation2").retry_count).toBe(1);
 await request("/admin/rotations/rotation2/prepared",{NewKeyID:"new",OldKeyIDs:["old"]});const emergency=await request("/admin/rotations/rotation2/emergency",{OldKeyIDs:["old"]});expect(emergency.effects[0].type).toBe("emergency_revoke");
});

test("federation callback verifies signed ID Token, JIT uniqueness, disable",async()=>{
 await request("/admin/federation/providers",{id:"workforce",tenant_id:"acme",app_id:"console",kind:"oidc",issuer:base,provisioning_mode:"jit",link_policy:"strict",claim_mapping:{subject:"sub"},oidc:{client_id:"example-client",expected_audiences:["example-client"],redirect_uri:"https://client.example/callback",allowed_algorithms:["RS256"]}});
 const {tokens}=await oidcLogin();const callback={ProviderID:"workforce",IDToken:tokens.id_token,Nonce:" nonce "};
 await request("/admin/federation/callback",{...callback,IDToken:tokens.id_token+"x"},400);
 const state=await request("/admin/federation/callback",callback);
 expect(state.identities.some((i:any)=>i.provider_id==="workforce")).toBe(true);
 await request("/admin/federation/callback",callback,400); // one-time nonce replay is rejected
 await request(`/admin/federation/identities/${state.identities[0].id}/disable`,{});
 await request("/admin/federation/callback",callback,400);
});

test("CSRF origin/token enforcement over HTTPS",async()=>{
 const {cookie}=await oidcLogin();const sid=cookie.split("=")[1];
 const call=(origin:string,token:string)=>fetch(base+"/api/change",{method:"POST",headers:{cookie,origin,"X-CSRF-Token":token},tls:{ca}});
 expect((await call(base,"demo-csrf-"+sid)).status).toBe(204);
 expect((await call("https://evil.example","demo-csrf-"+sid)).status).toBe(403);
 expect((await call(base,"wrong")).status).toBe(403);
 expect((await call("","demo-csrf-"+sid)).status).toBe(403);
 const duplicate=await fetch(base+"/api/change",{method:"POST",headers:{cookie:cookie+"; "+cookie,origin:base,"X-CSRF-Token":"demo-csrf-"+sid},tls:{ca}});expect(duplicate.status).toBe(403);
 const multiple=await fetch(base+"/api/change",{method:"POST",headers:{cookie,origin:base,"X-CSRF-Token":"demo-csrf-"+sid+", second"},tls:{ca}});expect(multiple.status).toBe(403);
});

test("HMAC real request binding rejects replay/method/path/query/body tampering",async()=>{
 const secret="example-only-hmac-secret-32-bytes!",body='{"status":"approved"}',path="/signed/orders/a%2Fb",query="view=full&sort=asc";
 function headers(nonce:string){const envelope={key_id:"demo-service",nonce,signed_at:new Date().toISOString(),method:"POST",path,query,body_digest:"sha256:"+createHash("sha256").update(body).digest("hex")};
 // encoding/json escapes ampersands even inside string values.
 const canonical=JSON.stringify(envelope).replaceAll("&","\\u0026").replaceAll("<","\\u003c").replaceAll(">","\\u003e");
 return {"X-HMAC-Key-ID":envelope.key_id,"X-HMAC-Nonce":nonce,"X-HMAC-Signed-At":envelope.signed_at,"X-HMAC-Signature":createHmac("sha256",secret).update(canonical).digest("base64url")};}
 const send=(h:any,p=path,q=query,b=body,method="POST")=>fetch(base+p+"?"+q,{method,headers:h,body:b,tls:{ca}});
 const replay=headers(randomUUID());expect((await send(replay)).status).toBe(200);expect((await send(replay)).status).toBe(401);
 expect((await send(headers(randomUUID()),path,query,body,"PUT")).status).toBe(401);
 expect((await send(headers(randomUUID()),"/signed/orders/other")).status).toBe(401);
 expect((await send(headers(randomUUID()),path,"sort=asc&view=full")).status).toBe(401);
 expect((await send(headers(randomUUID()),path,query,'{"status":"rejected"}')).status).toBe(401);
});

test("private_key_jwt RS256/EdDSA client signatures, JTI replay and audience",async()=>{
 for(const algorithm of ["RS256","EdDSA"]){
 const pair=algorithm==="RS256"?generateKeyPairSync("rsa",{modulusLength:2048}):generateKeyPairSync("ed25519");
 const id="client-"+algorithm,kid="key-"+algorithm;
 await request("/admin/machine/clients",{ID:id,TenantID:"acme",Key:{...pair.publicKey.export({format:"jwk"}),kid,use:"sig",alg:algorithm}});
 const assertion=(aud=base+"/machine/token",expires=30)=>{const now=Math.floor(Date.now()/1000);const h=Buffer.from(JSON.stringify({alg:algorithm,kid,typ:"JWT"})).toString("base64url"),p=Buffer.from(JSON.stringify({iss:id,sub:id,aud,iat:now,exp:now+expires,jti:randomUUID()})).toString("base64url"),input=h+"."+p;return input+"."+sign(algorithm==="RS256"?"RSA-SHA256":null,Buffer.from(input),pair.privateKey).toString("base64url")};
 const exchange=(jwt:string,audience="jobs-api",scope="jobs:run")=>form("/machine/token",{grant_type:"client_credentials",client_id:id,client_assertion_type:"urn:ietf:params:oauth:client-assertion-type:jwt-bearer",client_assertion:jwt,audience,scope},"");
 const raw=assertion();let r=await exchange(raw);expect(r.status).toBe(200);const token=await r.json() as any;
 r=await exchange(raw);expect(r.status).toBe(401);
 expect((await exchange(assertion("https://evil.example/token"))).status).toBe(401);
 expect((await exchange(assertion(),"admin-api")).status).toBe(401);
 expect((await exchange(assertion(),"jobs-api","jobs:admin")).status).toBe(401);
 const job=await fetch(base+"/machine/jobs",{method:"POST",headers:{authorization:"Bearer "+token.access_token,"X-Tenant":"acme"},tls:{ca}});expect(job.status).toBe(200);
 await request(`/admin/machine/clients/${id}/disable`,{});
 expect((await exchange(assertion())).status).toBe(401);
 expect((await fetch(base+"/machine/jobs",{method:"POST",headers:{authorization:"Bearer "+token.access_token,"X-Tenant":"acme"},tls:{ca}})).status).toBe(401);
 }
});

test("digest Client Credentials and actual signing key rotation/JWKS/revocation",async()=>{
 const c=await request("/admin/machine/clients",{ID:"secret-client",TenantID:"acme"});
 const exchange=(secret=c.secret)=>form("/machine/token",{grant_type:"client_credentials",audience:"jobs-api",scope:"jobs:run"},"Basic "+btoa(c.id+":"+secret));
 expect((await exchange("wrong")).status).toBe(401);
 let r=await exchange();expect(r.status).toBe(200);const old=await r.json() as any;
 const header=(raw:string)=>JSON.parse(Buffer.from(raw.split(".")[0],"base64url").toString());const oldKid=header(old.access_token).kid;
 const job=(token:string,tenant="acme")=>fetch(base+"/machine/jobs",{method:"POST",headers:{authorization:"Bearer "+token,"X-Tenant":tenant},tls:{ca}});
 expect((await job(old.access_token,"other")).status).toBe(403);
 const replacement=await request("/admin/machine/keys/rotate",{});
 r=await exchange();expect(r.status).toBe(200);const fresh=await r.json() as any;expect(header(fresh.access_token).kid).toBe(replacement.kid);
 expect((await job(old.access_token)).status).toBe(200);expect((await job(fresh.access_token)).status).toBe(200);
 const jwks=await request("/machine/jwks",undefined,200,"");expect(jwks.keys.map((k:any)=>k.kid)).toContain(oldKid);expect(jwks.keys.map((k:any)=>k.kid)).toContain(replacement.kid);
 await request(`/admin/machine/keys/${oldKid}/revoke`,{});
 expect((await job(old.access_token)).status).toBe(401);expect((await job(fresh.access_token)).status).toBe(200);
 const revoked=await request("/machine/jwks",undefined,200,"");expect(revoked.keys.map((k:any)=>k.kid)).not.toContain(oldKid);
 await request(`/admin/credentials/${c.credential_id}/revoke`,{});expect((await exchange()).status).toBe(401);
});

test("AppGrant actual JWT reaches API and revocation invalidates it",async()=>{
 await request("/admin/apps",{id:"orders-provider",provider_tenant_id:"provider",name:"Orders",requested_scopes:["order:read"],allowed_audiences:["orders-api"],published:true});
 await request("/admin/app-grants",{id:"appgrant-http",provider_tenant_id:"provider",provider_app_id:"orders-provider",consumer_tenant_id:"acme",consumer_app_id:"gateway-app",requested_permissions:["order:read"],requested_audiences:["orders-api"],requested_expires_at:future(),requested_by:"admin"});
 await request("/admin/app-grants/appgrant-http/approve",{Permissions:["order:read"],Audiences:["orders-api"],ExpiresAt:future()});await request("/admin/app-grants/appgrant-http/activate",{});
 const exchange=(scope="order:read",password="gateway-password")=>form("/access/app-grant/token",{grant_id:"appgrant-http",scope},"Basic "+btoa("gateway:"+password));
 expect((await exchange("order:write")).status).toBe(403);expect((await exchange("order:read","wrong")).status).toBe(403);
 const r=await exchange();expect(r.status).toBe(200);const token=await r.json() as any;
 await request("/access/provider/orders",undefined,200,"Bearer "+token.access_token);
 await request("/admin/app-grants/appgrant-http/revoke",{});
 await request("/access/provider/orders",undefined,401,"Bearer "+token.access_token);
});

test("Token Exchange bounded subject/actor API and RunAs parent cascade",async()=>{
 const actor={Type:"service",ID:"gateway",TenantID:"acme"},subject={Type:"user",ID:"alice",TenantID:"acme"};
 await request("/admin/delegations",{id:"exchange-http",tenant_id:"acme",mode:"restricted",actor,subject,scopes:["order:read"],audiences:["orders-api"],resources:{ProjectIDs:["p1"]},expires_at:future(),approval:{required:true},reason_required:true});
 await request("/admin/delegations/exchange-http/approve",{});await request("/admin/delegations/exchange-http/activate",{});
 const parent={ID:"http-parent",TenantID:"acme",Principal:actor,ExpiresAt:future()};
 await request("/admin/run-as",{Session:{id:"http-runas",parent_session_id:parent.ID,delegation_id:"exchange-http",actor,subject,reason:"support"},Scopes:["order:read"],Resource:{TenantID:"acme",ProjectID:"p1"},Parent:parent});
 await request("/admin/run-as/http-runas/security");
 const source=await request("/admin/access/source-token",{});
 const exchange=(scope:string)=>form("/access/exchange",{subject_token:source.access_token,scope},"Basic "+btoa("gateway:gateway-password"));
 expect((await exchange("order:write")).status).toBe(403);
 const r=await exchange("order:read");expect(r.status).toBe(200);const tok=await r.json() as any;
 const claims=JSON.parse(Buffer.from(tok.access_token.split(".")[1],"base64url").toString());expect(claims.sub).toBe("alice");expect(claims.actor.sub).toBe("gateway");expect(claims.exp-claims.iat).toBeLessThanOrEqual(600);
 await request("/access/orders/p1",undefined,200,"Bearer "+tok.access_token);await request("/access/orders/p2",undefined,403,"Bearer "+tok.access_token);
 await request("/admin/run-as/end-parent/http-parent",{});await request("/admin/run-as/http-runas/security",undefined,400);
 await request("/admin/delegations/exchange-http/revoke",{});await request("/access/orders/p1",undefined,403,"Bearer "+tok.access_token);
});

test("Session concurrency limit, actual TOTP step-up and recovery-code replay",async()=>{
 await request("/admin/browser-sessions",{ID:"browser-old"});await request("/admin/browser-sessions",{ID:"browser-current"});
 const payment=(sid:string,device="known",code="",id="stepup-totp")=>fetch(base+"/payments/approve",{method:"POST",headers:{cookie:"browser_session="+sid,"X-Device":device,"X-TOTP-ID":id,"X-TOTP-Code":code},tls:{ca}});
 expect((await payment("browser-old")).status).toBe(200);
 await request("/admin/browser-sessions/limit",{Current:"browser-current",Maximum:1});expect((await payment("browser-old")).status).toBe(401);
 expect((await payment("browser-current","new")).status).toBe(401);
 const enrollment=await request("/admin/mfa/totp",{id:"stepup-totp",tenant_id:"acme",account_id:"alice"});
 // Activate with the previous time-window code; the sensitive operation uses
 // the current window, exercising real verification and replay consumption.
 await request("/admin/mfa/stepup-totp/activate",{Code:totp(enrollment.secret,-1)});
 expect((await payment("browser-current","new",totp(enrollment.secret))).status).toBe(200);
 expect((await payment("browser-current","new",totp(enrollment.secret))).status).toBe(401);
 const recovery=await request("/admin/recovery-codes",{});await request("/admin/recovery-codes/consume",{Code:recovery.code});await request("/admin/recovery-codes/consume",{Code:recovery.code},400);
});

test("account recovery requires stored replacement credential proof",async()=>{
 await request("/admin/accounts",{id:"recover-user",tenant_id:"acme"});
 await request("/admin/recovery",{id:"recover-http",tenant_id:"acme",account_id:"recover-user",required_factors:["email"],require_approval:true,expires_at:future()});
 await request("/admin/recovery/recover-http/factor",{Factor:"email"});await request("/admin/recovery/recover-http/approve",{});await request("/admin/recovery/recover-http/replace",{});
 await request("/admin/recovery/recover-http/confirm",{TenantID:"acme",AccountID:"recover-user",CredentialID:"missing",CredentialKind:"password",PreviousVersion:1,NewVersion:2},400);
 await request("/admin/passwords",{ID:"recover-pwd",TenantID:"acme",AccountID:"recover-user",Identifier:"recover@example.com",Password:"replacement-password"});
 await request("/admin/recovery/recover-http/confirm",{TenantID:"acme",AccountID:"recover-user",CredentialID:"recover-pwd",CredentialKind:"password",PreviousVersion:1,NewVersion:2});
 await request("/password/login",{TenantID:"acme",Identifier:"recover@example.com",Password:"replacement-password"},200,"");
});

test("Ladon role inheritance/explicit deny and actual Gin permission route",async()=>{
 await request("/admin/ladon/roles",{ID:"reader",TenantID:"acme",Name:"Reader"});await request("/admin/ladon/roles",{ID:"manager",TenantID:"acme",Name:"Manager",ParentIDs:["reader"]});
 await request("/admin/ladon/permissions",{TenantID:"acme",RoleID:"reader",Permission:"order:read"});await request("/admin/ladon/permissions",{TenantID:"acme",RoleID:"manager",Permission:"order:cancel"});await request("/admin/ladon/assignments",{TenantID:"acme",SubjectType:"user",SubjectID:"alice",RoleID:"manager"});
 await request("/admin/ladon/roles",{ID:"reader",TenantID:"acme",Name:"Reader",ParentIDs:["manager"]},400);
 const target={TenantID:"acme",AppID:"orders",Kind:"order",ID:"42"},subject={Type:"user",ID:"alice",TenantID:"acme"};
 await request("/admin/ladon/policies",{ID:"allow-http",TenantID:"acme",Subject:subject,Permission:"order:read",Resource:target,Effect:"allow"});
 await request("/gin/orders/42",undefined,200,"Basic "+btoa("alice:alice-password"));
 await request("/gin/orders/42",undefined,401,"");
 await request("/admin/ladon/policies",{ID:"deny-http",TenantID:"acme",Subject:subject,Permission:"order:read",Resource:target,Effect:"deny"});
 await request("/gin/orders/42",undefined,403,"Basic "+btoa("alice:alice-password"));
 expect((await request("/admin/ladon/check",{Subject:subject,Permission:"order:read",Resource:{...target,TenantID:"other"}})).Effect).toBe("deny");
 expect(JSON.stringify(await request("/admin/gin/metadata"))).toContain("/gin/orders/:id");const conflict=await request("/admin/gin/register-conflict",{});expect(conflict.rejected).toBe(true);expect(conflict.metadata_unchanged).toBe(true);
});

test("virtual passkey assertion binds origin/rp/challenge/signature and clone counter",async()=>{
 const {publicKey,privateKey}=generateKeyPairSync("ed25519");await request("/admin/passkeys",{ID:"passkey-http",Key:{...publicKey.export({format:"jwk"}),kid:"passkey",alg:"EdDSA",use:"sig"}});
 const challenge=await request("/admin/passkeys/passkey-http/challenge",{});
 const assertion=(count:number,origin=challenge.origin)=>{const client=Buffer.from(JSON.stringify({type:"webauthn.get",challenge:challenge.challenge,origin}));const auth=Buffer.alloc(37);createHash("sha256").update(challenge.rpId).digest().copy(auth);auth[32]=5;auth.writeUInt32BE(count,33);const input=Buffer.concat([auth,createHash("sha256").update(client).digest()]);return {ClientDataJSON:client.toString("base64url"),AuthenticatorData:auth.toString("base64url"),Signature:sign(null,input,privateKey).toString("base64url")}};
 await request("/admin/passkeys/passkey-http/assert",assertion(1,"https://evil.example"),400);
 const valid=assertion(1);await request("/admin/passkeys/passkey-http/assert",{...valid,Signature:valid.Signature.slice(0,-4)+"AAAA"},400);
 await request("/admin/passkeys/passkey-http/assert",valid);await request("/admin/passkeys/passkey-http/assert",valid,400);
 await request("/admin/passkeys/passkey-http/challenge",{});await request("/admin/passkeys/passkey-http/assert",assertion(1),400);
});

test("Modify constraints are enforced on returned rows, missing applier fails closed",async()=>{
 await request("/admin/roles",{id:"limited",tenant_id:"acme",name:"Limited",policies:[{permission:"report:export",effect:"modify",constraints:[{Kind:"limit",Attributes:{max:1}},{Kind:"field_allow",Attributes:{fields:["id","total"]}}]}]});
 await request("/admin/assignments",{tenant_id:"acme",project_id:"limited-project",subject_type:"user",subject_id:"alice",role_id:"limited"},400);
 await request("/admin/projects",{id:"limited-project",tenant_id:"acme",name:"Limited"});await request("/admin/assignments",{tenant_id:"acme",project_id:"limited-project",subject_type:"user",subject_id:"alice",role_id:"limited"});
 const call=(no=false)=>fetch(base+"/reports/limited-project",{headers:{authorization:"Basic "+btoa("alice:alice-password"),"X-Tenant":"acme","X-Region":"east",...(no?{"X-Demo-No-Applier":"true"}:{})},tls:{ca}});
 let r=await call();expect(r.status).toBe(200);const rows=await r.json() as any[];expect(rows.length).toBe(1);expect(Object.keys(rows[0]).sort()).toEqual(["id","total"]);expect((await call(true)).status).toBe(412);
});

test("federation invitation single consumption with a signed identity",async()=>{
 const {tokens}=await oidcLogin();const claims=JSON.parse(Buffer.from(tokens.id_token.split(".")[1],"base64url").toString());
 await request("/admin/federation/providers",{id:"partner-http",tenant_id:"partners",app_id:"console",kind:"oidc",issuer:base,provisioning_mode:"invite",link_policy:"strict",claim_mapping:{subject:"sub"},oidc:{client_id:"example-client",expected_audiences:["example-client"],redirect_uri:"https://client.example/callback",allowed_algorithms:["RS256"]}});
 await request("/admin/federation/invitations",{id:"invite-http",tenant_id:"partners",app_id:"console",provider_id:"partner-http",issuer:base,subject:claims.sub,expires_at:future()});
 const callback={ProviderID:"partner-http",IDToken:tokens.id_token,Nonce:" nonce ",InviteID:"invite-http"};const state=await request("/admin/federation/callback",callback);expect(state.invitations.find((i:any)=>i.id==="invite-http").status).toBe("consumed");
 await request("/admin/federation/callback",{...callback,Nonce:"wrong"},400);
});

test("local/tenant/global logout effects and actual session invalidation",async()=>{
 await request("/admin/browser-sessions",{ID:"logout-scope"});
 const p=await request("/admin/logout/plan",{scope:"tenant",tenant_id:"acme",account_id:"alice"});expect(p.complete).toBe(true);
 const r=await fetch(base+"/payments/approve",{method:"POST",headers:{cookie:"browser_session=logout-scope"},tls:{ca}});expect(r.status).toBe(401);
 const partial=await request("/admin/logout/plan",{scope:"global",tenant_id:"acme",account_id:"alice",provider:{provider_id:"workforce",broker_session_id:"broker"}});expect(partial.complete).toBe(false);
 const complete=await request("/admin/logout/plan",{scope:"global",tenant_id:"acme",account_id:"alice",provider:{provider_id:"workforce",supports_back_channel:true}});expect(complete.complete).toBe(true);expect(complete.effects.some((e:any)=>e.type==="idp_backchannel_logout")).toBe(true);
});

test("RS256/EdDSA key lifecycle, retained verification, revoke and time-window expiry",async()=>{
 for(const algorithm of ["RS256","EdDSA"]){const p="/admin/key-profiles/"+algorithm;await request(p,{Algorithm:algorithm});const first=await request(p+"/rotate",{});const old=await request(p+"/token",{});await request(p+"/verify",{Token:old.token});await request(p+"/advance",{Seconds:1});await request(p+"/rotate",{});const fresh=await request(p+"/token",{});await request(p+"/verify",{Token:old.token});await request(p+"/revoke/"+first.kid,{});await request(p+"/verify",{Token:old.token},400);await request(p+"/verify",{Token:fresh.token});await request(p+"/advance",{Seconds:121});await request(p+"/verify",{Token:fresh.token},400);await request(p+"/token",{},400);}
});

test("password rehash signal and identity binding suspension",async()=>{
 await request("/admin/accounts",{id:"rehash-user",tenant_id:"acme"});await request("/admin/passwords",{ID:"rehash-pwd",TenantID:"acme",AccountID:"rehash-user",Identifier:"rehash@example.com",Password:"rehash-password"});const result=await request("/admin/passwords/rehash-check",{ID:"rehash-pwd",Password:"rehash-password"});expect(result.Valid).toBe(true);expect(result.NeedsRehash).toBe(true);await request("/admin/bindings/rehash-pwd-binding/suspend",{});await request("/password/login",{TenantID:"acme",Identifier:"rehash@example.com",Password:"rehash-password"},401,"");
});

test("risk decisions and unauthorized admin boundary",async()=>{
 const low=await request("/admin/risk/evaluate",{tenant_id:"acme",account_id:"alice",device:{id:"known",known:true,trusted:true}});expect(low.effect).toBe("allow");
 const high=await request("/admin/risk/evaluate",{tenant_id:"acme",account_id:"alice",credential_leaked:true});expect(high.effect).toBe("deny");
 await request("/admin/accounts",{id:"intruder",tenant_id:"acme"},401,"");
});
