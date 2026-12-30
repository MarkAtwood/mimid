// Sent-line and service-reply assertions shared by the IRC pack tests.
//
// A client-API stub records commands one per item. `assertSentLines`
// compares them exactly, without CR-LF, so a wrong verb, target,
// parameter or space fails. The three line builders cover the service
// forms every pack can choose between. Buffers are accepted and decoded
// as UTF-8; nothing else is normalised.
//
// The Python and Perl builders beside this file are the same functions
// for the first-wave packs; crates/mimid-agent-irc/tests/client_packs.rs
// holds all three to the same names.

"use strict";

const SERVICE_NICK = "*mimid";

function text(line) {
  if (Buffer.isBuffer(line)) {
    return line.toString("utf8");
  }
  if (typeof line !== "string") {
    throw new TypeError(
      `sent lines must be a string or a Buffer, got ${typeof line}`,
    );
  }
  return line;
}

function command(value) {
  const line = text(value);
  if (line === "") {
    throw new Error("a service command is not empty");
  }
  if (line.includes("\r") || line.includes("\n")) {
    throw new Error("a service command is one IRC line");
  }
  return line;
}

/** `MIMID <command>`, for scripts and /quote. */
function mimidLine(value) {
  return `MIMID ${command(value)}`;
}

/** `SQUERY *mimid :<command>`. */
function squeryLine(value) {
  return `SQUERY ${SERVICE_NICK} :${command(value)}`;
}

/** `PRIVMSG *mimid :<command>`, what /msg *mimid sends. */
function privmsgLine(value) {
  return `PRIVMSG ${SERVICE_NICK} :${command(value)}`;
}

/** Assert that the captured command lines are exactly `expected`. */
function assertSentLines(actual, expected) {
  for (const each of [actual, expected]) {
    if (typeof each === "string" || Buffer.isBuffer(each)) {
      throw new TypeError("pass arrays of lines, not one line");
    }
  }
  const got = Array.from(actual, text);
  const want = Array.from(expected, text);
  const same =
    got.length === want.length && got.every((line, at) => line === want[at]);
  if (!same) {
    throw new Error(
      `sent lines differ\nexpected: ${JSON.stringify(want)}\n` +
        `actual:   ${JSON.stringify(got)}`,
    );
  }
}

/**
 * The trailing text of each NOTICE from the service nick in `lines`.
 *
 * The source may be the bare nick or a full `nick!user@host` mask, with
 * or without IRCv3 message tags. Lines not from that nick are ignored.
 */
function serviceReplyTexts(lines, serviceNick = SERVICE_NICK) {
  const replies = [];
  for (const raw of lines) {
    let line = text(raw);
    if (line.startsWith("@")) {
      const space = line.indexOf(" ");
      if (space === -1) {
        continue;
      }
      line = line.slice(space + 1);
    }
    if (!line.startsWith(":")) {
      continue;
    }
    const rest = line.slice(1);
    const afterSource = rest.indexOf(" ");
    if (afterSource === -1) {
      continue;
    }
    const source = rest.slice(0, afterSource);
    if (source !== serviceNick && !source.startsWith(`${serviceNick}!`)) {
      continue;
    }
    const remainder = rest.slice(afterSource + 1);
    const afterCommand = remainder.indexOf(" ");
    if (afterCommand === -1) {
      continue;
    }
    if (remainder.slice(0, afterCommand) !== "NOTICE") {
      continue;
    }
    const params = remainder.slice(afterCommand + 1);
    const trailing = params.indexOf(" :");
    if (trailing === -1) {
      continue;
    }
    replies.push(params.slice(trailing + 2));
  }
  return replies;
}

module.exports = {
  SERVICE_NICK,
  assertSentLines,
  mimidLine,
  privmsgLine,
  serviceReplyTexts,
  squeryLine,
};
