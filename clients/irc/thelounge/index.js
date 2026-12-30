// MIMI service verbs for The Lounge.
//
// The plugin registers one command, /mimi, and nothing else. The
// command table is the generated verbs.json packaged beside this file;
// the plugin does not repeat it, and loads it from its own package
// directory because that is where an installed copy lives.
//
// /mimi <verb> [args] sends the common verb as the raw IRC command
// MIMID <verb> [args] on the caller's own network, through
// client.runAsUser with the numeric channel id of the target. Verbs
// outside the common table are refused locally and nothing is sent.
//
// There is no NOTICE hook. The Command and PublicClient APIs expose no
// incoming-message event, and reaching into target.network.irc would be
// reaching past the API, so service replies take The Lounge's own
// route: an open *mimid query receives them, and otherwise they appear
// in the lobby.
//
// The Lounge's plugin API is experimental. This plugin follows the
// stable 4.5.2 source where the public documentation disagrees with it:
// runAsUser needs the leading slash and a numeric target id.

"use strict";

const fs = require("node:fs");
const path = require("node:path");

const SERVICE_NICK = "*mimid";

/**
 * The final argument that The Lounge's pinned irc-framework would
 * rewrite: with more than one argument it prefixes a colon to a last
 * argument that starts with `:` or holds any whitespace. raw.ts passes
 * space-split arguments through, so the plugin applies the same test
 * and refuses rather than putting different bytes on the wire.
 */
const REWRITTEN_FINAL_ARGUMENT = /^:|\s/;

function loadVerbs() {
  const table = JSON.parse(
    fs.readFileSync(path.join(__dirname, "verbs.json"), "utf8"),
  );
  const verbs = new Map();
  for (const verb of table.verbs) {
    verbs.set(verb.name, verb);
  }
  return verbs;
}

const VERBS = loadVerbs();

function usage() {
  return [
    "usage: /mimi <verb> [args] (raw MIMID on this network)",
    `common verbs: ${[...VERBS.keys()].sort().join(" ")}`,
    `use /msg ${SERVICE_NICK} <command> for anything outside the common table,`,
    "and for any command whose text must arrive exactly as typed",
  ];
}

function say(client, target, lines) {
  for (const line of lines) {
    client.sendMessage(line, target.chan);
  }
}

/**
 * The command line to send, or a list of lines to say locally instead.
 *
 * `args` keeps its empty fields, so repeated interior spaces and tabs
 * survive the join. Only the verb is normalised; everything after the
 * first token is the user's own bytes.
 */
function build(args) {
  const line = args.join(" ").trim();
  if (line === "") {
    return { local: usage() };
  }
  const match = /^(\S+)([\s\S]*)$/.exec(line);
  const verb = match[1].toLowerCase();
  const remainder = match[2];

  if (!VERBS.has(verb)) {
    return {
      local: [
        `${verb} is not a common MIMI verb; nothing was sent.`,
        "Secret, media, operator and transport-only verbs are not in this pack.",
      ],
    };
  }

  if (/[\0\r\n]/.test(line)) {
    return {
      local: ["a MIMI command must be one non-NUL IRC line; nothing was sent."],
    };
  }

  const send = `${verb}${remainder}`;

  // The test is on what irc-framework will see, not on this plugin's
  // own argument array: The Lounge's raw.ts splits the whole raw line
  // on single spaces and passes the parts to irc.raw, so the parts are
  // `MIMID`, the verb and the rest, and the last of those is the one
  // rawString may rewrite. A field holding a tab, or one starting with
  // a colon, is that case.
  const parts = `MIMID ${send}`.split(" ");
  const last = parts[parts.length - 1];
  if (parts.length > 1 && REWRITTEN_FINAL_ARGUMENT.test(last)) {
    return {
      local: [
        "that last argument would be rewritten on the way out, so nothing was sent.",
        `send it as /msg ${SERVICE_NICK} ${send} instead,`,
        "which carries the text as one trailing parameter.",
      ],
    };
  }

  return { send };
}

module.exports = {
  onServerStart(api) {
    api.Commands.add("mimi", {
      allowDisconnected: false,
      input(client, target, command, args) {
        const built = build(args);
        if (built.local) {
          say(client, target, built.local);
          return true;
        }
        // The leading slash is required by stable inputLine: without it
        // the value is sent as an ordinary message. /raw is The Lounge's
        // own built-in and reaches irc.raw on the caller's network, and
        // the numeric channel id keeps it there.
        client.runAsUser(`/raw MIMID ${built.send}`, target.chan.id);
        return true;
      },
    });
  },
};

// Exported for the offline suite, which drives `build` directly as well
// as through a stub api.
module.exports.build = build;
module.exports.VERBS = VERBS;
