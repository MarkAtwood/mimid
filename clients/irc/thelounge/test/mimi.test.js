// Offline tests for the real The Lounge MIMI plugin.
//
// Run directly with `node --test clients/irc/thelounge/test/` or
// through the `thelounge_pack` Rust test. The installable package, as
// its `files` list names it, is copied into a temporary directory and
// loaded from there, so a table left out of that list fails here.
// Nothing needs a network, a The Lounge instance, or npm.

"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test, describe } = require("node:test");

const THELOUNGE_DIR = path.join(__dirname, "..");
const CLIENTS_IRC = path.join(THELOUNGE_DIR, "..");

const harness = require(path.join(CLIENTS_IRC, "harness", "sent_lines.js"));

const EXCLUDED_VERBS = [
  "password",
  "passwords",
  "media-secret",
  "call",
  "start-call",
  "call-signal",
  "rekey",
  "users",
  "dcc",
  "xdcc",
];

/** Copy the package as `files` names it, and load that copy. */
function installed() {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(THELOUNGE_DIR, "package.json"), "utf8"),
  );
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mimid-thelounge-"));
  fs.writeFileSync(
    path.join(directory, "package.json"),
    JSON.stringify(manifest),
  );
  for (const name of manifest.files) {
    fs.copyFileSync(path.join(THELOUNGE_DIR, name), path.join(directory, name));
  }
  return { manifest, plugin: require(path.join(directory, manifest.main)) };
}

/** A stub of the Command API, recording what the plugin registers. */
function stubApi() {
  const registered = new Map();
  return {
    registered,
    Commands: {
      add(name, handler) {
        registered.set(name, handler);
      },
    },
  };
}

/** A stub client: what it ran as the user, and what it said locally. */
function stubClient() {
  return {
    ran: [],
    said: [],
    runAsUser(command, targetId) {
      this.ran.push({ command, targetId });
    },
    sendMessage(text, chan) {
      this.said.push({ text, chan });
    },
  };
}

function target(id, name) {
  return { chan: { id, name } };
}

/** `/mimi <typed>` as The Lounge splits it: on single spaces, empties kept. */
function typed(handler, client, where, text) {
  return handler.input(client, where, "mimi", text === "" ? [] : text.split(" "));
}

const { manifest, plugin } = installed();

describe("registration", () => {
  test("registers exactly one command, and not while disconnected", () => {
    const api = stubApi();
    plugin.onServerStart(api);
    assert.deepEqual([...api.registered.keys()], ["mimi"]);
    assert.equal(api.registered.get("mimi").allowDisconnected, false);
  });

  test("the packaged table is the common catalogue", () => {
    const root = JSON.parse(
      fs.readFileSync(path.join(CLIENTS_IRC, "verbs.json"), "utf8"),
    );
    assert.deepEqual(
      [...plugin.VERBS.keys()].sort(),
      root.verbs.map((verb) => verb.name).sort(),
    );
    for (const excluded of EXCLUDED_VERBS) {
      assert.equal(plugin.VERBS.has(excluded), false, excluded);
    }
  });

  test("the files list carries the table, or the copy would not load", () => {
    assert.ok(manifest.files.includes("verbs.json"));
    assert.ok(manifest.files.includes(manifest.main));
    assert.ok(manifest.keywords.includes("thelounge-plugin"));
    assert.equal(manifest.license, "Apache-2.0");
  });
});

describe("sent lines", () => {
  const api = stubApi();
  plugin.onServerStart(api);
  const handler = api.registered.get("mimi");

  test("the exact MIMID line, per command", () => {
    const client = stubClient();
    const where = target(7, "#chat");
    typed(handler, client, where, "rooms");
    typed(handler, client, where, "leave #chat");
    typed(handler, client, where, "ban #chat bob 7d spamming links");
    typed(handler, client, where, "verify alice@a.example code 123456");
    harness.assertSentLines(
      client.ran.map((call) => call.command.replace(/^\/raw /, "")),
      [
        harness.mimidLine("rooms"),
        harness.mimidLine("leave #chat"),
        harness.mimidLine("ban #chat bob 7d spamming links"),
        harness.mimidLine("verify alice@a.example code 123456"),
      ],
    );
  });

  test("the leading slash and the numeric channel id are both required", () => {
    const client = stubClient();
    typed(handler, client, target(42, "#chat"), "rooms");
    assert.equal(client.ran[0].command, "/raw MIMID rooms");
    assert.equal(client.ran[0].targetId, 42);
    assert.equal(typeof client.ran[0].targetId, "number");
  });

  test("each client's command stays on its own target", () => {
    const alice = stubClient();
    const bob = stubClient();
    typed(handler, alice, target(1, "#a"), "rooms");
    typed(handler, bob, target(2, "#b"), "rooms");
    assert.deepEqual(
      alice.ran.map((call) => call.targetId),
      [1],
    );
    assert.deepEqual(
      bob.ran.map((call) => call.targetId),
      [2],
    );
  });

  test("repeated interior spaces survive, because empty fields are kept", () => {
    const client = stubClient();
    typed(handler, client, target(1, "#chat"), "burn #chan hello  world");
    assert.equal(client.ran[0].command, "/raw MIMID burn #chan hello  world");
  });

  test("an upper-case verb is lowered and its arguments are not", () => {
    const client = stubClient();
    typed(handler, client, target(1, "#chat"), "LEAVE #Chat");
    assert.equal(client.ran[0].command, "/raw MIMID leave #Chat");
  });

  test("utf-8 and quotes pass through", () => {
    const client = stubClient();
    typed(handler, client, target(1, "#c"), "contact add alice@a.example \u00c1gnes");
    assert.equal(
      client.ran[0].command,
      "/raw MIMID contact add alice@a.example \u00c1gnes",
    );
  });

  test("every common verb emits its line", () => {
    for (const name of [...plugin.VERBS.keys()].sort()) {
      const client = stubClient();
      typed(handler, client, target(1, "#chat"), `${name} x y`);
      assert.equal(client.ran.length, 1, name);
      harness.assertSentLines(
        client.ran.map((call) => call.command.replace(/^\/raw /, "")),
        [harness.mimidLine(`${name} x y`)],
      );
    }
  });
});

describe("refused locally", () => {
  const api = stubApi();
  plugin.onServerStart(api);
  const handler = api.registered.get("mimi");

  function refuses(text, note) {
    const client = stubClient();
    typed(handler, client, target(1, "#chat"), text);
    assert.equal(client.ran.length, 0, note || text);
    assert.ok(client.said.length > 0, note || text);
    return client;
  }

  test("bare /mimi is local usage", () => {
    const client = refuses("", "bare");
    assert.match(client.said[0].text, /usage/);
  });

  test("an unknown or excluded verb sends nothing", () => {
    refuses("nosuchverb x");
    for (const excluded of EXCLUDED_VERBS) {
      refuses(`${excluded} x`);
    }
  });

  test("CR, LF and NUL send nothing", () => {
    for (const bad of ["rooms a\rb", "rooms a\nb", "rooms a\u0000b"]) {
      refuses(bad, JSON.stringify(bad));
    }
  });

  test("a final field the pinned irc-framework would rewrite is refused", () => {
    // 4.5.2 pins 9578e59 and 4.6.0-pre.2 pins 807fa50; both prefix a
    // colon to a last argument matching /^:|\s/ when there is more
    // than one. Sending different bytes silently is the thing to
    // avoid, so the plugin says so and sends nothing.
    for (const bad of ["burn #chan :text", "burn #chan a\tb"]) {
      const client = refuses(bad, JSON.stringify(bad));
      assert.match(client.said[0].text, /rewritten/);
      assert.ok(
        client.said.some((line) => line.text.includes("/msg *mimid")),
        "the refusal points at the trailing-parameter form",
      );
    }
  });

  test("an ordinary colon earlier in the line is fine", () => {
    const client = stubClient();
    typed(handler, client, target(1, "#chat"), "burn #chan a:b c");
    assert.equal(client.ran[0].command, "/raw MIMID burn #chan a:b c");
  });

  test("the handler always claims the command", () => {
    const client = stubClient();
    for (const text of ["", "rooms", "nosuchverb", "burn #chan :x"]) {
      assert.equal(typed(handler, client, target(1, "#chat"), text), true, text);
    }
  });
});

describe("what the plugin does not do", () => {
  test("it registers no NOTICE handler and reaches past no API", () => {
    const api = stubApi();
    let touched = false;
    const where = {
      chan: { id: 1, name: "#chat" },
      get network() {
        touched = true;
        return { irc: {} };
      },
    };
    plugin.onServerStart(api);
    const client = stubClient();
    typed(api.registered.get("mimi"), client, where, "rooms");
    assert.equal(touched, false, "target.network was read");
    assert.deepEqual([...api.registered.keys()], ["mimi"]);
  });

  test("the source neither evaluates nor offers an excluded command", () => {
    const source = fs.readFileSync(path.join(THELOUNGE_DIR, "index.js"), "utf8");
    assert.equal(source.includes("eval("), false);
    assert.equal(source.includes("child_process"), false);
    const readme = fs.readFileSync(path.join(THELOUNGE_DIR, "README.md"), "utf8");
    for (const excluded of EXCLUDED_VERBS) {
      assert.equal(readme.includes(`/mimi ${excluded}`), false, excluded);
      assert.equal(readme.includes(`/msg *mimid ${excluded}`), false, excluded);
      assert.equal(readme.includes(`/raw MIMID ${excluded}`), false, excluded);
    }
  });

  test("the service reply text the README documents matches the harness", () => {
    // The plugin handles no NOTICE; this records what a real run must
    // show, read the same way every other pack's suite reads it.
    assert.deepEqual(
      harness.serviceReplyTexts([
        "@time=2026-12-30T00:00:00Z :*mimid!m@h NOTICE alice :two  spaces",
        ":bob!b@h NOTICE alice :not the service",
      ]),
      ["two  spaces"],
    );
  });
});
