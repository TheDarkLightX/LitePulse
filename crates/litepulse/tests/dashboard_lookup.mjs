// Run with node --test crates/litepulse/tests/dashboard_lookup.mjs. No running LitePulse service or browser required.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const html = readFileSync(new URL("../assets/dashboard.html", import.meta.url), "utf8");
const script = html.match(/<script>([\s\S]+?)<\/script>/)[1];
const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, {
    textContent: "", handlers: {}, children: [],
    addEventListener(event, handler) { this.handlers[event] = handler; },
    setAttribute(key, value) { this[key] = value; },
    removeAttribute(key) { delete this[key]; },
    replaceChildren() { this.children = []; },
    append(...items) { this.children.push(...items); },
  });
  return elements.get(id);
}
const calls = [];
const page = {
  location: new URL("http://localhost:8545/dashboard"),
  document: { getElementById: element, createElement: () => element(Symbol()) },
  URLSearchParams, AbortController, setTimeout() {}, clearTimeout() {}, setInterval() {},
  fetch: (url, options) => new Promise(resolve => calls.push({ url, options, resolve })),
};
runInNewContext(script, page);
const { lookupRequest, lookupAmount, lookupResult } = page;
const address = "0x" + "ab".repeat(20), hash = "0x" + "cd".repeat(32);
const pin = { blockNumber: "0x2a", blockHash: "0x" + "ef".repeat(32) };
const account = { ...pin, address, exists: true, balance: "0x1", nonce: "0x20000000000001" };
const receipt = { ...pin, transactionHash: hash, gasUsed: "0x5208", effectiveGasPrice: "0x1" };
const reply = result => ({ jsonrpc: "2.0", id: 1, result });
const inspect = (input, result) => lookupResult(lookupRequest(input), reply(result), "PLS");

test("only a full address or hash selects a read method", () => {
  assert.equal(lookupRequest(" " + address.toUpperCase() + " ").method, "litepulse_getAccount");
  assert.equal(lookupRequest(address).params[1], "latest");
  assert.equal(lookupRequest(hash).method, "eth_getTransactionReceipt");
  assert.equal(lookupRequest(hash).params.length, 1);
  for (const invalid of ["", address.slice(2), address + "0", hash + "00", hash.slice(0, -1) + "z"])
    assert.equal(lookupRequest(invalid), null);
});

test("balances, nonces and gas costs preserve every digit", () => {
  assert.equal(lookupAmount(0n, "PLS"), "0 PLS");
  assert.equal(lookupAmount(1n, "tPLS"), "0.000000000000000001 tPLS");
  assert.equal(lookupAmount(123456789012345678901234567890n, "PLS"), "123456789012.34567890123456789 PLS");
  assert.equal(lookupAmount(1n, "–"), "1 wei");
  const view = inspect(address, account);
  assert.equal(view.message, "0.000000000000000001 PLS at block #42");
  assert.equal(view.facts.find(([label]) => label === "Nonce")[1], "9007199254740993");
  const absent = inspect(address, { ...account, exists: false, balance: "0x0", nonce: "0x0" });
  assert.match(absent.facts[0][1], /Absent/);
  const paid = inspect(hash, { ...receipt, status: "0x1" });
  assert.equal(paid.facts.find(([label]) => label === "Gas cost")[1], "0.000000000000021 PLS");
});

test("missing, unavailable, legacy, failed and successful receipts remain distinct", () => {
  assert.match(inspect(hash, null).message, /outcome is unknown/);
  const error = { jsonrpc: "2.0", id: 1, error: { code: -32000 } };
  assert.match(lookupResult(lookupRequest(hash), error, "PLS").message, /unavailable/);
  assert.match(inspect(hash, { ...receipt, root: pin.blockHash }).message, /no execution status/);
  assert.match(inspect(hash, { ...receipt, status: "0x0" }).message, /failed/);
  assert.match(inspect(hash, { ...receipt, status: "0x1" }).message, /succeeded/);
});

test("reject mismatched responses, malformed quantities and contradictory fields", () => {
  for (const change of [{ address: hash }, { exists: false }, { nonce: "0x01" },
    { balance: "0x" + "a".repeat(65) }, { blockHash: null }, { balance: 1 }])
    assert.match(inspect(address, { ...account, ...change }).message, /unexpected/);
  assert.match(inspect(hash, { ...receipt, transactionHash: address, status: "0x1" }).message, /unexpected/);
  assert.match(inspect(hash, { ...receipt, root: pin.blockHash, status: "0x1" }).message, /unexpected/);
  for (const change of [{ id: 2 }, { error: { code: -32000 } }, { jsonrpc: "1.0" }])
    assert.match(lookupResult(lookupRequest(address), { ...reply(account), ...change }, "PLS").message, /unexpected/);
});

test("a late reply cannot replace a newer result or repopulate a cleared lookup", async () => {
  const field = element("lookupInput"), button = element("lookupButton");
  const message = element("lookupMessage");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "api/status");
  field.value = "invalid";
  await button.handlers.click();
  assert.equal(calls.length, 1);
  field.value = address;
  field.handlers.input();
  const slow = button.handlers.click();
  await button.handlers.click();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].url, page.location.origin + "/");
  assert.equal(calls[1].options.mode, "same-origin");
  field.value = hash;
  field.handlers.input();
  assert.equal(calls[1].options.signal.aborted, true);
  const fresh = button.handlers.click();
  calls[2].resolve({ ok: true, json: () => reply({ ...receipt, status: "0x1" }) });
  await fresh;
  calls[1].resolve({ ok: true, json: () => reply(account) });
  await slow;
  assert.match(message.textContent, /succeeded/);
  field.value = "";
  field.handlers.input();
  assert.equal(message.textContent, "");
  assert.equal(element("lookupFacts").children.length, 0);
});

test("a busy or restricted listener leaves lookup available for a retry", async () => {
  const field = element("lookupInput"), button = element("lookupButton");
  field.value = address;
  field.handlers.input();
  for (const [status, expected] of [[503, /busy/], [401, /denied/], [403, /denied/]]) {
    const pending = button.handlers.click();
    calls.at(-1).resolve({ ok: false, status });
    await pending;
    assert.match(element("lookupMessage").textContent, expected);
    assert.equal(button["aria-disabled"], undefined);
  }
});

test("privacy summary distinguishes direct peers, proxy policy and unknown status", () => {
  const { privacyView } = page;
  assert.equal(privacyView()[0], "Unknown");
  assert.equal(privacyView({mode: "__proto__"})[0], "Unknown");
  assert.match(privacyView({mode: "private"})[1], /public IP/);
  assert.match(privacyView({mode: "tor", proxyRequired: true})[0], /proxy required/);
  const [, info] = privacyView({mode: "strict", proxyRequired: true, transactionRelay: false});
  assert.match(info, /relay is off/);
  assert.match(info, /three cover/);
  assert.match(info, /Verify Tor separately/);
});
