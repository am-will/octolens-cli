# octolens-cli

A command-line client for the [Octolens](https://octolens.com) MCP server. Any agent that can
run shell commands (Claude Code, Codex, Cursor, a cron job, you) can use Octolens through it,
with no MCP connector to configure.

Zero dependencies. Node ≥ 18.

> Unofficial community tool, not affiliated with or endorsed by Octolens.

## Install

```bash
git clone https://github.com/am-will/octolens-cli && cd octolens-cli
npm install -g .                   # or `npm link` while developing; puts `octolens` on your PATH
# or run in place:  node bin/octolens.mjs <command>
```

(`npm install -g github:am-will/octolens-cli` is blocked by default in recent npm versions; clone first.)

## Use

```bash
octolens login                     # one-time browser sign-in (OAuth + PKCE, tokens refresh automatically)
octolens tools                     # discover what's available (fetched live from the server)
octolens <tool> --help             # options for a tool, generated from its schema
octolens <tool> --option value     # run it
```

Tools are discovered at runtime, so new Octolens tools appear in the CLI without an update.

## Teach your agents about it

```bash
octolens install-skill             # writes ~/.claude/skills/octolens/SKILL.md (Claude Code)
octolens skill >> AGENTS.md        # or paste the same instructions anywhere else (Codex, Cursor, …)
```

## Details

- Output: results on stdout (JSON when the tool returns JSON), diagnostics on stderr.
- Exit codes: `0` ok · `1` tool error · `2` not authenticated · `3` bad usage · `4` network.
- Arguments: `--name value`, `--flag`/`--no-flag`, repeat for arrays, JSON for objects, or `--json '{…}'` / `--json -` / `--json @file` for everything at once.
- Credentials: `~/.config/octolens/auth.json` (mode 600). `OCTOLENS_TOKEN` env overrides it (CI/headless).
- SSH / remote machines: `octolens login --paste`, then open the printed URL in any browser and paste back the URL it redirects to.
- `--server` / `OCTOLENS_MCP_URL` points the CLI at any MCP server that uses standard MCP OAuth.
- Tests: `npm test` (spawns the CLI against a mock MCP + OAuth server).
