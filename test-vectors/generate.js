// SPDX-License-Identifier: AGPL-3.0-only
// Generates test-vectors/canonical-json.json: `node test-vectors/generate.js > test-vectors/canonical-json.json`.
// JCS (RFC 8785): keys sorted by UTF-16 code units at every level, ECMAScript
// number and string serialization, no whitespace (SEAL v1 RFC section 7.3).
// Every SEAL implementation tests itself against the generated file.
const crypto = require("crypto");
function jcs(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isFinite(v)) throw new Error("non-finite");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
}
const f64 = hex => Buffer.from(hex, "hex").readDoubleBE(0);
const canon = [
  // RFC 8785 section 3.2.2
  { name: "rfc8785-3.2.2-mixed",
    input: '{\n  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n  "literals": [null, true, false]\n}' },
  // RFC 8785 section 3.2.3: key order by UTF-16 code units
  { name: "rfc8785-3.2.3-sorting",
    input: '{\n  "\\u20ac": "Euro Sign",\n  "\\r": "Carriage Return",\n  "\\ufb33": "Hebrew Letter Dalet With Dagesh",\n  "1": "One",\n  "\\ud83d\\ude00": "Emoji: Grinning Face",\n  "\\u0080": "Control",\n  "\\u00f6": "Latin Small Letter O With Diaeresis"\n}' },
  { name: "nested-unsorted-keys-in-objects-and-arrays",
    input: '{"params":{"name":"t","arguments":{"z":1,"a":[{"y":2,"b":{"d":4,"c":3}},{"x":1}]}},"method":"tools/call","jsonrpc":"2.0","id":7}' },
  { name: "strings-escapes-and-unicode",
    input: '{"s":"quote \\" backslash \\\\ slash / ctl \\u0000\\u0001\\u001f\\b\\f\\n\\r\\t del \\u007f ls \\u2028 ps \\u2029 e-acute \\u00e9 emoji \\ud83d\\ude00 cjk \\u6f22"}' },
  // A JS object lists integer-like names first in numeric order; JCS sorts every name as a string.
  { name: "integer-like-names-sort-as-strings",
    input: '{"b":0,"10":1,"9":2,"a":{"2":"x","10":"y","-1":"z"}}' },
  { name: "null-and-empty-containers",
    input: '{"n":null,"o":{},"a":[],"ao":[{}],"aa":[[]],"t":true,"f":false}' },
  { name: "numbers-within-ijson",
    input: '{"n":[0,-0,1,-1,1.0,1.50,0.1,-0.5,1e-7,1E-7,0.000001,123456789.125,9007199254740991,-9007199254740991,5e-324,2.5e-10,4.35]}' },
];
// RFC 8785 Appendix B: IEEE 754 bit patterns and their serialization.
const appendixB = ["0000000000000000","8000000000000000","0000000000000001","8000000000000001",
  "7fefffffffffffff","ffefffffffffffff","4340000000000000","c340000000000000","4430000000000000",
  "44b52d02c7e14af5","44b52d02c7e14af6","44b52d02c7e14af7","444b1ae4d6e2ef4e","444b1ae4d6e2ef4f",
  "444b1ae4d6e2ef50","3eb0c6f7a0b5ed8c","3eb0c6f7a0b5ed8d","41b3de4355555553","41b3de4355555554",
  "41b3de4355555555","41b3de4355555556","41b3de4355555557","becbf647612f3696","43143ff3c1cb0959"];
for (const h of appendixB) {
  const x = f64(h);
  canon.push({ name: "rfc8785-appendix-b-" + h, ieee754: h, input: "[" + JSON.stringify(x) + "]" });
}
for (const c of canon) c.expected = jcs(JSON.parse(c.input));
const LIMIT = 2 ** 53 - 1;
function ijsonOk(v) {
  if (typeof v === "number") return Number.isFinite(v) && Math.abs(v) <= LIMIT;
  if (v && typeof v === "object") return Object.values(v).every(ijsonOk);
  return true;
}
// An MCP tools/call payload around the given arguments.
const call = args => '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":' + args + '}}';
const refuse = [
  { name: "integer-above-2^53-1", payload: call('{"n":9007199254740992}') },
  { name: "integer-below-minus-2^53-1", payload: call('{"n":-9007199254740992}') },
  { name: "large-float", payload: call('{"n":1e30}') },
  { name: "large-number-in-array", payload: call('{"a":[1,2,18446744073709551616]}') },
];
for (const r of refuse) if (ijsonOk(JSON.parse(r.payload))) throw new Error("not refused: " + r.name);
// Envelopes: a fixed test key (seed 0x00..0x1f), never a real one.
const seed = Buffer.from([...Array(32).keys()]);
const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(12);
const envelopes = [];
const env = (name, payloadText, ts) => {
  const timestampUnix = Math.floor(Date.parse(ts) / 1000);
  const canonical = jcs({ payload: JSON.parse(payloadText), security_token: "test.security.token", timestamp: timestampUnix });
  const signature = crypto.sign(null, Buffer.from(canonical, "utf8"), priv).toString("base64");
  envelopes.push({ name, security_token: "test.security.token", timestamp: ts, timestamp_unix: timestampUnix, payload: payloadText, canonical, signature });
};
env("tools-call-unsorted", canon[2].input, "2026-12-12T12:00:00Z");
env("tools-call-unicode", '{"jsonrpc":"2.0","id":"r-1","method":"tools/call","params":{"name":"echo","arguments":{"text":"\\u00e9\\ud83d\\ude00 \\"q\\" \\\\ \\n","keys":{"\\ufb33":1,"\\ud83d\\ude00":2,"\\u20ac":3}}}}', "2026-12-12T12:00:00.750Z");
env("tools-call-numbers", '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"n","arguments":{"f":[1.0,1.5,1e-7,0.1,-0,9007199254740991]}}}', "2026-12-12T12:00:01+00:00");
const out = {
  title: "SEAL v1 canonical message test vectors",
  canonical_form: "JCS, RFC 8785 (SEAL v1 RFC section 7.3)",
  payload_rule: "I-JSON, RFC 7493: a number outside +/-(2^53-1) or not finite is refused at signing and at verification",
  generated_by: "test-vectors/generate.js",
  canonicalize: canon,
  refuse_at_signing_and_verification: refuse,
  envelopes: { public_key_base64: pub.toString("base64"), private_key_seed_hex: seed.toString("hex"), note: "Test key only. The canonical message is {payload, security_token, timestamp} with timestamp in Unix seconds.", cases: envelopes },
};
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
