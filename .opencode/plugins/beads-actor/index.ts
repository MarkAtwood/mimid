import { Plugin } from "@opencode/plugin"

// Beads defaults to Git's user.name, which makes every agent write look like
// Mark's. Give each OpenCode session its own actor so created_by and the
// event history distinguish the human from each agent session.
export default Plugin.define({
  id: "beads-actor",
  async setup(ctx) {
    const registration = await ctx.shell.hook("create.before", (event) => {
      // The hook's environment does not carry the session id, but the shell's
      // does. Expand it when the command starts rather than recording one
      // actor for every OpenCode session.
      event.command = `export BEADS_ACTOR="opencode/\${OPENCODE_SESSION_ID:-unknown}"\n${event.command}`
    })
    return () => registration.dispose()
  },
})