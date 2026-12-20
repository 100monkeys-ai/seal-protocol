// SPDX-License-Identifier: MIT
// Generates test-vectors/service-envelope.json:
//   node test-vectors/generate-service.js > test-vectors/service-envelope.json
// The SEAL v1 service envelope (RFC Appendix G): valid envelopes every
// verifier MUST accept, and refused envelopes each failing exactly one of
// the seven checks, which every verifier MUST refuse at that check. The
// keys below are test keys, generated for these vectors and never used
// anywhere else.
const crypto = require("crypto");

const ISSUER_PEM = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDeT8OGyZNtbDw7
OakzXVQBi+UTeMj5w1Cvpdj9hkO7tOMiwwI1GTEO6pU6gZWotl6O8xpe0M7AenDG
98zqU9WZJDug5aVnJaUEeCUXH5qr/ljLcEGlumjW5MNjzauyAujqC8uHqZjWJwtV
GzWNaiV0mVNOQBwFc+82Eu4w5TsusBOmw+UN598cR5ZU1XmkrecP7tfh3CTq9Di0
1j3hr22CDc1j9qNTnPZ6XBjNK4lCITM6FPkYQfqZVNRP9csZAJzEVvSpBR3g3BVj
QV2lvtuiZQKbjatOXkD7fJm8rFdjKw8wJBMTRT/3svJILjYM3BELlr/potMMQv6S
qcwBQh77AgMBAAECggEAFdZbLB/o4QeP8xFhUxZVbI5DwxUX4mp5JofYBMjt8yZI
zKu//I9FuzCRcBA1yNjN+Qsp1l564+IjHQ61jKvas3khRYpi8Pridsns4S4z90+I
t8ZTH7OfHY/8t9ts6vnpZY27DgLVOVQK6buk5KGkndhINcuLKE33FXMbZECTZUZ5
O88iSwFVEjZ7z53lDtCC3GOxl8r7I/9sJ5iscL+D8uiaJHXm8LFLsQ/sjnVoQl6N
T8PNixfMezQuqQN44CyIJsMppTNSOJeFqql94xuYCY4leUTRdLvxZ3f5usbcGxjl
p0eNC/sEy4tnLuvUYW0PXnFMLxEqGIu2P7rmFiCXIQKBgQDxiC+r/j45yEND7cU0
FAnKJFefcHQdZs9f5537SeRy2/LXSPc8Cki+8ZoNtFfedfKK3KDvw1DWKnK73mT1
9REoZN+nX/5jNH7ljdDTH0bUAqMOM489+L6cL+aQU6kXn8JCMfvBqN+x9bLYCtbh
JWHdbr2U0fF+BP6N4lfi1cEE1QKBgQDroNbJqX5wyoGuMf6/aavXLpU7nOdjRiI7
bfA72wwrEUMBCemKNaCVvAYvrseAfruaNibOTH1sVq3IxJOnBoQSizx+vXzHXsQj
wNuylf+Wa05yujwp1DdGfilpN52F/hCNnTT3d4BHWCyYkotHRSQ2BLkv6eRQaT5Q
/kewsVS8jwKBgQDU2wwIKztzeMWu67BLQQ2Pk4+U92mdL6m5/0j+2BP4FVZh2+/m
fbm2bP0y7qgxaQiiz+UU57ApzabnYgrfp2XDj4J64uIxU2Yxr1VFed7VoK1KKq4m
Ez0IMD6lGtV9+FEePSZ9ePIKx1khhAvyxxsEJj/1E0AbqxMav0psoaxFMQKBgGj/
nzb2BJYWZ3tMZAy/9gdJhs6tuJ6QXijFcMv7bIy0gHsyA5PHGewfgVI2PEiSMN8j
Sl+bzjg81+wjTPic+rWYvjhsD/J31EdqZXxLQz2wS6DsRGsPWiJbjfCJC/Ttpkq0
xymPYuZn8Fd81fvIX76ClFM5krgSbeaBqUiffPcZAoGBAJpStrHAb1LzhrBfxYLO
deplOtb/nMoyslj6T370pJwMdHEb16oBNNyKXRtqkJlIAUIauhS3IiqRcTv8phDu
o3JyKkapHxw+YuqHPHFBWKui7BIBxQrHTcThpGJhCiVdcd+pFnOalYdcA+nfyqHv
j5WyETqDat6Tg44GKcBJOHh6
-----END PRIVATE KEY-----`;
const OTHER_PEM = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCc5RxTPjFJOEt5
2DMD2g27MdD6FM9b7EpLbm1/UJI7tY/2cBJZ41LcA3q8kLleAU0u+iImvEPmrV79
XvtWhaeuFb60uGWOv6VUMJj3UKHW+ocRbAiSSa7mO1ejxbCNsFP2JpLXzjctrntR
oGyN8jTok6I7D8d1w45m43rQJODb6HiFs7CaAobzA2VDrmC43EUq9N5dMNBSrgGz
C6QmHLg20fpvQZWBN5k8pBwj8ywLAkk57YdQboJiHp4frFQEwl641ed8Pl0m0RXO
rlEduIniQUK15PTljShGUURFlH1nlFXiC4AkthHIyEf0gaNBdICJqPNnowvCGwOT
IZfAAJJPAgMBAAECggEAOiIeQ63In0Ovm58DEAtMiS7lKrRpPLspsBdjlQfqlxso
E3zlH88+FW1ondPWC0HaMmzWGJorYp6ckq8N27o8LiG6fsXQQ3s5LB+xnfmPbdN4
Fnl8F5AbsQ0N5Q3L5EQQaCVUxYeQJGoBIXaaomG7Pu3s74tiMX1bFz50dAkmE/TT
ZUP4+MockI+QrZaRgWNkbn2rc1cFPkta1P7d/AMcYpy17d4P8K85op9ySgS94n93
qfqtuLWq8xeqKzHP0Evjhze3xVqzphJyFT7ac6qZF0+JE/oEUwwoTub2Q+LTAubm
dQPSwRAfFW2EydJUOrXAYzMZNlHKeCGLpdKkG5zoGQKBgQDUi3EZDocqGLRfclCD
QAmx7ClGhM7YKPxQSMyFqUCgBuhQipNODveiRO25NH4PuvKI17oBuhEEjRxczN5V
+Hc3cF9nBiJlC8jwNw3Y4qUNo5FHPDEwsKMUKLvb1p1OHGfXrMt8mL7D2+hfkAQl
lkhA0KYvNczGPam+2vjGNGYbYwKBgQC8+PhW9FBuNXz2uuiqLxG/MpYPR4v+4AHd
xggOfFeYDuy5y6ylpRgJlkd18uo/ao+xGl9hlMTqZlbYIiF83GG3R6tsruKpMBrh
BHzkc/5nNr4QFI7P80BilOjha0u+/SPlrp8I1xeYFcBk98wazVHaO2ILOYMFU2Y2
OvSU913/JQKBgC4bhdBit22paE+gU9j1JmVDjvyuSNTZp0qfUEbanZtZhEIcnbH8
SzoXa96WhZZR/tUyvzYqsBBlsDZtdvn9aZdMOFX4HbP/53o85zMaj6WyywxCAYXH
e8kewQoCt6M/REOkR4xi8lc4uGMqscuZm1j8KmDpcd+7drxhckBFE7VzAoGBAI8Y
zR0zdnBuKom/cY3lhL/O85jwac+AG4mvesxVVhM8QgBTfhIVGUWxOb3US5PoApVu
zglbmV2ST3LtLYSacZhTOjlbmSHa3o/EUTrBp0TLTFNq7dYEcp3z+wEvubUPhY5Y
k+8iyagN2Jnclv84uSHTU+QCEfgHdl/cdvcS9mfNAoGBAMlP/RrZvba4dnxPl6b7
RIT5exdNMsFVA3/zFgqo/q8rP8rdBkJzBWYoGi7S4Fj4dK3wA1LSzqmjiEevJFEk
SRbowuf/UW6LJ+qX18ig1RdiSo90g+NW27ja2hiJOFqBjcEl6nBw2YavGf0jNS/e
Yv3PrpCY5M/kGarC2D3Z/c7j
-----END PRIVATE KEY-----`;

const b64u = b => Buffer.from(b).toString("base64url");
const sha256 = b => crypto.createHash("sha256").update(b).digest();
const jcs = v => {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
};

const issuerKey = crypto.createPrivateKey(ISSUER_PEM);
const otherKey = crypto.createPrivateKey(OTHER_PEM);
const jwk = crypto.createPublicKey(issuerKey).export({ format: "jwk" });
const kid = b64u(sha256(JSON.stringify({ e: jwk.e, kty: "RSA", n: jwk.n })));
const jwks = { keys: [{ kty: "RSA", alg: "RS256", use: "sig", kid, n: jwk.n, e: jwk.e }] };

const seed = name => sha256("seal-protocol service envelope test key: " + name);
const edKey = name => crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed(name)]),
  format: "der", type: "pkcs8",
});
const edPublic = key => crypto.createPublicKey(key).export({ format: "jwk" }).x;
const thumbprint = x => b64u(sha256(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`));

const ISSUER = "https://api.example.test";
const RECEIVER = "orchestrator";
const NOW = 1766200000;
const EE = "/aegis.execution_events.v1.ExecutionEvents/Publish";
const INVOKE = "/aegis.seal_gateway.v1.GatewayInvocationService/InvokeTool";

const worker = edKey("worker");
const orchestrator = edKey("orchestrator");
const stranger = edKey("stranger");

const jwt = (header, claims, key = issuerKey) => {
  const input = b64u(JSON.stringify(header)) + "." + b64u(JSON.stringify(claims));
  return input + "." + b64u(crypto.sign("sha256", Buffer.from(input), key));
};
const svcHeader = { alg: "RS256", typ: "seal-service+jwt", kid };
const service = (key, role, service, over = {}, header = svcHeader, signer = issuerKey) => jwt(header, {
  iss: ISSUER, sub: `svc:${service}/7f3a`, aud: RECEIVER, role,
  cnf: { jkt: thumbprint(edPublic(key)) }, iat: NOW - 60, exp: NOW + 3540,
  jti: `jti-${role}-${Object.keys(over).join("-") || "base"}`, ...over,
}, signer);
const act = (over = {}, header = { alg: "RS256", typ: "JWT", kid }, signer = issuerKey) => jwt(header, {
  iss: ISSUER, sub: "agent:7c1d", aud: "aegis-agents", exec_id: "exec-1", tenant_id: "tenant-a",
  act_sub: "user-42", scp: "default", security_context: "default", wid: "w-1",
  iat: NOW - 600, exp: NOW + 3000, ...over,
}, signer);

const workerToken = service(worker, "worker", "temporal-worker");
const orchToken = service(orchestrator, "orchestrator", "orchestrator", { aud: ["gateway", RECEIVER] });

const body = Buffer.from("0a06657865632d311001", "hex");
const envelope = (key, f) => {
  const e = {
    protocol: "seal/v1", security_token: f.token,
    public_key: f.public_key ?? edPublic(key), payload_digest: sha256(f.body ?? body).toString("hex"),
    method: f.method ?? "GRPC", path_or_rpc: f.path ?? EE, timestamp: f.timestamp ?? NOW,
  };
  if (f.act !== undefined) e.act_token = f.act;
  const canonical = jcs(e);
  e.signature = crypto.sign(null, Buffer.from(canonical), f.signer ?? key).toString("base64");
  return { envelope: e, canonical };
};
const request = (over = {}) => ({
  method: "GRPC", path_or_rpc: EE, body_base64: body.toString("base64"), ...over,
});

const valid = [];
const ok = (name, key, f, req, caller) => {
  const { envelope: e, canonical } = envelope(key, f);
  valid.push({ name, request: req, envelope: e, canonical, caller });
};
ok("worker-publishes-an-execution-event", worker, { token: workerToken }, request(),
  { sub: "svc:temporal-worker/7f3a", role: "worker", act_exec_id: null });
ok("orchestrator-calls-for-a-run-with-its-act-token", orchestrator,
  { token: orchToken, act: act(), path: INVOKE },
  request({ path_or_rpc: INVOKE, tenant_id: "tenant-a", execution_id: "exec-1" }),
  { sub: "svc:orchestrator/7f3a", role: "orchestrator", act_exec_id: "exec-1" });
ok("orchestrator-over-http-with-a-query", orchestrator,
  { token: orchToken, method: "POST", path: "/v1/internal/sessions?user=u-1", body: Buffer.from('{"a":1}') },
  { method: "POST", path_or_rpc: "/v1/internal/sessions?user=u-1", body_base64: Buffer.from('{"a":1}').toString("base64") },
  { sub: "svc:orchestrator/7f3a", role: "orchestrator", act_exec_id: null });

const refused = [];
const no = (name, check, key, f, req = request(), extra = {}) =>
  refused.push({ name, check, request: req, envelope: envelope(key, f).envelope, ...extra });

// 1. The token's signature against the issuer's key by kid.
no("token-signed-by-another-key", "token_signature", worker,
  { token: service(worker, "worker", "temporal-worker", {}, svcHeader, otherKey) });
no("token-names-an-unknown-kid", "token_signature", worker,
  { token: service(worker, "worker", "temporal-worker", {}, { ...svcHeader, kid: "unknown" }) });
no("token-of-another-typ", "token_signature", worker,
  { token: service(worker, "worker", "temporal-worker", {}, { alg: "RS256", typ: "JWT", kid }) });
no("empty-token-off-the-attestation-route", "token_signature", worker, { token: "" });
// 2. iss, aud naming the receiver, exp.
no("token-of-another-issuer", "token_claims", worker,
  { token: service(worker, "worker", "temporal-worker", { iss: "https://evil.example" }) });
no("token-not-for-this-receiver", "token_claims", worker,
  { token: service(worker, "worker", "temporal-worker", { aud: "gateway" }) });
no("token-expired", "token_claims", worker,
  { token: service(worker, "worker", "temporal-worker", { iat: NOW - 3600, exp: NOW }) });
no("token-lives-over-an-hour", "token_claims", worker,
  { token: service(worker, "worker", "temporal-worker", { iat: NOW - 60, exp: NOW + 3600 }) });
// 3. The envelope's signature by the key cnf.jkt names.
no("envelope-signed-by-another-key", "envelope_signature", worker,
  { token: workerToken, signer: stranger });
no("envelope-key-not-the-bound-key", "envelope_signature", stranger, { token: workerToken });
no("envelope-of-another-protocol", "envelope_signature", worker, { token: workerToken },
  request(), { mutate: { protocol: "seal/v2" } });
// 4. Timestamp within 30 s; the envelope unseen.
no("envelope-31-seconds-old", "freshness", worker, { token: workerToken, timestamp: NOW - 31 });
no("envelope-31-seconds-ahead", "freshness", worker, { token: workerToken, timestamp: NOW + 31 });
no("envelope-replayed", "freshness", worker, { token: workerToken }, request(), { repeat: true });
// 5. method, path_or_rpc and payload_digest equal to the request's.
no("method-not-the-requests", "binding", worker, { token: workerToken },
  request({ method: "POST" }));
no("rpc-not-the-requests", "binding", worker, { token: workerToken },
  request({ path_or_rpc: "/aegis.execution_events.v1.ExecutionEvents/PublishOutput" }));
no("digest-not-the-bodys", "binding", worker, { token: workerToken },
  request({ body_base64: Buffer.from("0a06657865632d321001", "hex").toString("base64") }));
// 6. role permitted for the route.
no("worker-off-execution-events", "role", worker, { token: workerToken, path: INVOKE },
  request({ path_or_rpc: INVOKE }));
// 7. The act token.
no("worker-presents-an-act-token", "act_token", worker, { token: workerToken, act: act() });
no("act-token-names-another-tenant", "act_token", orchestrator,
  { token: orchToken, act: act(), path: INVOKE },
  request({ path_or_rpc: INVOKE, tenant_id: "tenant-b" }));
no("act-token-names-another-execution", "act_token", orchestrator,
  { token: orchToken, act: act(), path: INVOKE },
  request({ path_or_rpc: INVOKE, execution_id: "exec-2" }));
no("act-token-expired", "act_token", orchestrator,
  { token: orchToken, act: act({ exp: NOW - 1 }), path: INVOKE }, request({ path_or_rpc: INVOKE }));
no("act-token-signed-by-another-key", "act_token", orchestrator,
  { token: orchToken, act: act({}, undefined, otherKey), path: INVOKE }, request({ path_or_rpc: INVOKE }));
no("act-token-is-a-service-token", "act_token", orchestrator,
  { token: orchToken, act: orchToken, path: INVOKE }, request({ path_or_rpc: INVOKE }));

// A mutated envelope keeps its signature: the mutation is what is refused.
for (const r of refused) if (r.mutate) { Object.assign(r.envelope, r.mutate); delete r.mutate; }

// Proof of possession at the attestation: no token, signed by the key it binds.
const ATTEST = "/v1/seal/service-attest";
const attestBody = Buffer.from(JSON.stringify({ audiences: ["orchestrator"] }));
const attestReq = { method: "POST", path_or_rpc: ATTEST, body_base64: attestBody.toString("base64") };
const possession = {
  valid: { request: attestReq,
    envelope: envelope(worker, { token: "", method: "POST", path: ATTEST, body: attestBody }).envelope,
    public_key: edPublic(worker) },
  refused: [
    { name: "possession-off-the-attestation-route", check: "token_signature",
      request: { ...attestReq, path_or_rpc: EE },
      envelope: envelope(worker, { token: "", method: "POST", path: EE, body: attestBody }).envelope },
    { name: "possession-with-a-token", check: "token_signature", request: attestReq,
      envelope: envelope(worker, { token: workerToken, method: "POST", path: ATTEST, body: attestBody }).envelope },
    { name: "possession-signed-by-another-key", check: "envelope_signature", request: attestReq,
      envelope: envelope(worker, { token: "", method: "POST", path: ATTEST, body: attestBody, signer: stranger }).envelope },
    { name: "possession-stale", check: "freshness", request: attestReq,
      envelope: envelope(worker, { token: "", method: "POST", path: ATTEST, body: attestBody, timestamp: NOW - 31 }).envelope },
    { name: "possession-of-another-body", check: "binding",
      request: { ...attestReq, body_base64: Buffer.from('{"audiences":["gateway"]}').toString("base64") },
      envelope: envelope(worker, { token: "", method: "POST", path: ATTEST, body: attestBody }).envelope },
  ],
};

const out = {
  title: "SEAL v1 service envelope test vectors",
  specification: "SEAL v1 RFC Appendix G",
  generated_by: "test-vectors/generate-service.js",
  note: "Every key here is a test key, generated for these vectors only.",
  issuer: ISSUER, receiver: RECEIVER, now: NOW, jwks,
  role_table: { routes: { worker: ["/aegis.execution_events.v1.ExecutionEvents/"], orchestrator: ["/"] },
    act_roles: ["orchestrator", "gateway"] },
  keys: Object.fromEntries([["worker", worker], ["orchestrator", orchestrator], ["stranger", stranger]]
    .map(([n, k]) => [n, { seed_base64url: b64u(seed(n)), public_key: edPublic(k), jkt: thumbprint(edPublic(k)) }])),
  valid, refused, possession,
};
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
