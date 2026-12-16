# msrc-client

A standalone Python client, command-line tool and [Agent Skill](https://agentskills.io)
for the Microsoft Security Response Center (MSRC): list security-update releases, look
up a CVE, KB or product, and resolve the fix to a Microsoft Update Catalog package with
its direct download URL, size, SHA1/SHA256 and silent install command.

- **Standard library only** (Python 3.10+). No virtual environment is required to run it.
- Covers every endpoint of the MSRC CVRF v3.0 API, the MSRC CSAF distribution, and the
  Update Catalog's search / details / download pages.
- JSON output by default; `-f xml` returns the API's native CVRF XML where the server
  provides it and a generic XML rendering elsewhere; `-f table` for reading at a glance.
- Usable on its own or alongside
  [bigfix-skill](https://github.com/Jwalker107/bigfix-skill) to generate Fixlets
  (`--prefetch` emits BigFix `prefetch` lines).
- **Five shaped tools for LLM agents** (`msrc_find_fix`, `msrc_vulnerability`, `msrc_kb`,
  `msrc_search`, `msrc_verify_url`) exposed three ways from one implementation: a
  standard-library-only **MCP server**, a **Claude API Tool Runner** adapter, and a
  **Claude Code plugin** (skill + slash commands + the MCP server). See
  [Installing it for an AI agent](#installing-it-for-an-ai-agent) for the preference order.

## Install and run

```bash
# run in place, nothing to install
python msrc.py updates --limit 5 -f table

# or install the `msrc` command (editable install for development)
pip install .            # or: pip install -e ".[dev]"  (adds pytest)
msrc vuln CVE-2025-62215
```

`requirements.txt` is intentionally empty; `requirements-dev.txt` holds `pytest`.
Extras: `pip install ".[claude]"` adds the `anthropic` SDK for the Tool Runner adapter;
`pip install .` also installs the `msrc-mcp` console script (MCP server).

## Commands

```text
msrc updates [KEY]            security-update summaries; KEY = 2025-Nov | CVE-2025-62215 | 2025
     --since 90d --until DATE --year 2025 --orderby ... --skip N --limit N --ids-only
msrc cvrf ID [--summary]      one CVRF document (json/xml) or a digest
msrc vulns [--id DOC ...]     filter CVEs: --cve --kb --product --severity --impact --exploited
                              --disclosed --min-score --tag --cna --title  [--full]
msrc vuln CVE [--csaf]        everything about one CVE (document resolved automatically)
msrc kb KB [--downloads]      CVEs, products, supersedence, restart, fixed builds for a KB
msrc kbs [--id DOC]           every KB in a document with CVE counts
msrc products [PATTERN]       product tree (IDs, names, families, CPEs)
msrc product PATTERN          CVEs and KBs affecting matching products
msrc csaf CVE [--vex]         CSAF advisory / VEX;  msrc csaf --path advisories/index.txt
msrc csaf-index [--changes --since 7d] [--vex]      directory listing / change log
msrc csaf-provider            provider-metadata.json
msrc find-fix CVE|KB          CVE/KB -> KB(s), fixed builds, catalog package, URL, size, SHA1/SHA256,
     --product RX --arch x64   existence check, install command, BigFix prefetch (= msrc_find_fix tool)
msrc tool NAME [--json {...}] [--arg k=v]   call any msrc_* tool by name; --list shows schemas
msrc downloads KB|QUERY       catalog packages: URL, SHA1, SHA256, size, install command
     --arch x64 --product-filter RX --title-filter RX --classification RX
     --verify (HEAD) --hash (download + digest) --save-dir DIR --prefetch --max N
msrc catalog search|details|files   raw catalog operations
msrc verify URL... [--hash --expect-sha1 --expect-sha256 --expect-size]
msrc install-command FILE [--title "..."] [--allow-restart]
msrc metadata | service | swagger [--summary] | api PATH [--param k=v]
msrc cache [info|clear]
```

Global options (before or after the command): `-f json|xml|table`, `-o FILE`,
`--timeout`, `--retries`, `--cache-dir`, `--cache-ttl`, `--no-cache`, `--refresh`,
`--base-url`, `--csaf-base-url`, `--api-key`, `-v/-vv`.

### Examples

```bash
msrc updates --since 60d -f table                       # recent documents
msrc cvrf 2026-Dec --summary                            # counts, severities, KBs
msrc vulns --id 2026-Dec --exploited -f table           # exploited-in-the-wild this month
msrc vulns --id 2025-Nov --product "Windows Server 2025" --severity Critical -f table
msrc vuln CVE-2025-62215 --no-faq                       # products, KBs, CVSS, remediations
msrc kb KB5068861 --id 2025-Nov                         # what the KB fixes
msrc downloads KB5068861 --arch x64 --title-filter "Windows 11 Version 24H2" --verify --prefetch
msrc verify https://catalog.sf.dl.delivery.mp.microsoft.com/.../windows11.0-kb5068861-x64_acc4fe9c....msu \
     --expect-sha1 acc4fe9c928835c0d44cdc0419d1867dbd2b62b2
msrc csaf CVE-2025-62215 -o CVE-2025-62215.csaf.json
msrc cvrf 2025-Nov -f xml -o 2025-Nov.cvrf.xml          # native CVRF XML from the API
```

See [examples/workflows.md](examples/workflows.md) for complete sessions with output.

## Layout

```text
SKILL.md                      agent entry point: when to use, which command, the CVE->package workflow
msrc.py                       launcher (adds src/ to sys.path)
src/msrc_client/
  http.py                     urllib client: retries/backoff, on-disk cache, HEAD, streaming
  api.py                      MSRC CVRF v3.0 + CSAF distribution (updates, cvrf, csaf, $metadata, service)
  cvrf.py                     CVRF JSON model: products, vulnerabilities, KB index, enum labels
  catalog.py                  Update Catalog: search (paged), details, download files (SHA1/SHA256)
  verify.py                   HEAD existence/size/ETag-SHA1 checks, streaming hash
  install.py                  silent install command per package type
  output.py                   json / xml / table rendering
  cli.py                      argparse CLI (includes `find-fix` and `tool`)
  tools.py                    the five shaped tools + their JSON schemas (single source for every adapter)
  mcp_server.py               stdio MCP server, standard library only (`msrc-mcp`)
  claude_tools.py             @beta_tool adapter for the Claude API Tool Runner (extra: [claude])
scripts/
  msrc-mcp.py                 MCP server launcher that needs no install
  msrc-cmd.py                 helper behind the slash commands (free-form words -> one msrc_* tool call)
commands/*.md                 Claude Code slash commands: /msrc-fix /msrc-cve /msrc-kb /msrc-recent
skills/msrc-client/SKILL.md   plugin copy of SKILL.md (kept identical; a test enforces it)
.claude-plugin/plugin.json    plugin manifest; marketplace.json lets this repo be its own marketplace
.mcp.json                     plugin-scoped MCP server registration
reference/
  msrc-cvrf-api.md            endpoints, key formats, OData support matrix, sources
  cvrf-json.md                CVRF JSON field map and integer enumerations
  csaf.md                     CSAF/VEX distribution and document shape
  update-catalog.md           catalog scraping contract and package mapping
  install-commands.md         wusa / DISM / msiexec / product-specific switches, exit codes
  swagger.json                copy of the API's OpenAPI document (2026-12-12)
examples/workflows.md         worked sessions
tests/                        pytest suite with captured fixtures (offline)
pyproject.toml                package metadata, `msrc` console script
```

## Data sources

| Source | Used for | Documentation |
| --- | --- | --- |
| MSRC CVRF v3.0 API `https://api.msrc.microsoft.com/cvrf/v3.0` | update summaries, CVRF documents, CSAF passthrough, OData metadata | [swagger.json](https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json), [Swagger UI](https://api.msrc.microsoft.com/cvrf/v3.0/swagger/index.html), [reference/msrc-cvrf-api.md](reference/msrc-cvrf-api.md) |
| MSRC CSAF distribution `https://msrc.microsoft.com/csaf/` | per-CVE advisories and VEX, index and change log | [provider-metadata.json](https://msrc.microsoft.com/csaf/provider-metadata.json), [reference/csaf.md](reference/csaf.md) |
| Microsoft Update Catalog `https://www.catalog.update.microsoft.com` | packages, download URLs, SHA1/SHA256, supersedence | no public API; [reference/update-catalog.md](reference/update-catalog.md) |
| Download hosts (`catalog.sf.dl.delivery.mp.microsoft.com`, `download.windowsupdate.com`) | existence, size, ETag (= SHA1) | observed behaviour |

Further reading: [MSRC-Microsoft-Security-Updates-API](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API)
(Microsoft's sample code and PowerShell module), the
[Security Update Guide](https://msrc.microsoft.com/update-guide), the
[CVRF 1.2 specification](https://docs.oasis-open.org/csaf/csaf-cvrf/v1.2/csaf-cvrf-v1.2.html)
and [CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html).

## Behaviour notes

- **Caching**: GET responses are cached on disk (`%LOCALAPPDATA%\msrc-client\cache` on
  Windows, `~/.cache/msrc-client` elsewhere, or `MSRC_CACHE_DIR`). Summaries 6 h,
  documents 24 h, CSAF listings 1 h. `--refresh` re-fetches, `--no-cache` disables.
- **Retries**: 408/429/5xx and network errors are retried with exponential backoff
  (`--retries`, default 4) honouring `Retry-After`.
- **OData**: the server rejects `$top`, `$select`, `$count`, `$search` and string
  functions in `$filter`; the client applies those client-side and passes through what
  works (`$filter` on dates, `$orderby`, `$skip`).
- **Exit codes**: 0 ok, 2 bad input / `verify` found a missing URL, 3 HTTP failure.
- **Privacy**: requests carry a generic `User-Agent`; nothing about the caller is sent.

## Updating the tool

1. **API surface**: run `msrc swagger --summary -f table` and diff `reference/swagger.json`
   against a fresh `msrc swagger -o reference/swagger.json`. New paths go in `api.py` and
   the table in `reference/msrc-cvrf-api.md`.
2. **CVRF enumerations**: if a new integer appears in `Type` fields, align JSON against
   XML for one document (`msrc cvrf ID -f json` / `-f xml`) and extend the maps at the
   top of `cvrf.py` and `reference/cvrf-json.md`.
3. **Catalog HTML**: when `catalog search` / `files` / `details` return empty results,
   save the live pages, refresh `tests/fixtures/catalog-*.html`, adjust the regular
   expressions in `catalog.py`, and re-run `python -m pytest`.
4. **Install switches**: `install.py` and `reference/install-commands.md` together; cite
   the Microsoft Learn page you used.
5. **Tests**: `pip install -e ".[dev]" && python -m pytest`. Tests are offline; live
   smoke test with the examples in this README.
6. Bump `version` in `pyproject.toml`, `src/msrc_client/__init__.py` and `SKILL.md`.

## Installing it for an AI agent

One code path, several front doors. Pick by host; the table is ordered by preference.

### Preference order

| # | Install as | Works in | Speed per question | Token usage | Compatibility |
| --- | --- | --- | --- | --- | --- |
| 1 | **Claude Code plugin** (skill + 4 slash commands + MCP server) | Claude Code | Fastest: one tool call per question; the server process stays warm and shares the disk cache | Lowest: 5 tool definitions (~5.7 KB, ~1.5k tokens, loaded once per session) + 1-6 KB per result | Claude Code only (marketplace, `.mcp.json`, `commands/`); the skill folder inside it is also a plain Agent Skill |
| 2 | **MCP server** on its own | Any MCP host: Claude Code, Claude Desktop, Codex CLI, Cursor, Windsurf, VS Code, LM Studio, custom clients | Same as 1 | Same as 1 (no SKILL.md unless you add it) | Widest for tool calling; needs only `python` 3.10+ on PATH, no pip |
| 3 | **Claude API Tool Runner** adapter | Your own Python application calling the Claude API | One model turn per tool call; latency is your loop's | Same tool definitions and results as 1; plus your system prompt | Claude models only; `pip install "msrc-client[claude]"` and Claude API credentials |
| 4 | **Skill + CLI** (project `AGENTS.md` or `~/.claude/skills`) | Any agent that reads `SKILL.md` and can run a shell (Claude Code, Codex, Cursor, Copilot agents, …) | Each command is a fresh process (~0.3 s start + network); 2-4 commands per question unless the agent uses `find-fix` | SKILL.md (~2k tokens) on trigger + CLI JSON: 5-6x larger than tool output for `vuln`/`kb` (30 KB vs 4.7 KB; 24 KB vs 5.5 KB measured), equal when the agent runs `find-fix`/`tool` | Broadest: no MCP support needed, no plugin system needed |
| 5 | **CLI / Python library** | People, scripts, CI | n/a | n/a | Anything with Python 3.10+ |

Sizes were measured on 2026-12-13 against cached responses for CVE-2025-62215 / KB5068861;
a raw `cvrf 2026-Dec` is 38 MB, which is why the tools never return whole documents.
Install more than one when it helps: the plugin already contains 1, 2 and 4; adding 3 is
for applications, not for interactive agents. If you install the plugin, remove any
user-level `~/.claude/skills/msrc-*` link so the skill is not listed twice.

### Codex plugin

Install once in your Codex user profile to use it from any local project. From the
`msrc-client` checkout in PowerShell, run:

```powershell
python scripts/build-codex-plugin.py
codex plugin marketplace add (Resolve-Path ./build/codex).Path
codex plugin add msrc-client@msrc-local
```

Start a new Codex session. In the desktop app, reopen it to refresh the Plugins
directory, then select **MSRC Client** from **msrc-local** if it needs enabling.
Python 3.10+ must be on the PATH that Codex sees. Build and install need no pip
dependencies or API keys. Live lookups need access to Microsoft's endpoints.

Try asking “Which KB fixes CVE-2025-62215 on Windows 11 24H2 x64?” or select
the plugin's skill in the composer. In the CLI, use `/mcp` to check for the
`msrc` server. If you previously configured a standalone MSRC server for Codex,
disable that entry to avoid duplicate tools.

For short, fast answers, include the product, architecture and advisory month
when you know them. Ask for the specific fields you need. The bundled skill
routes most requests to one compact tool call. Lookups within the session reuse
loaded advisory documents, and the existing HTTP cache is shared across local
entry points. Full advisory detail and package hashing are available on request.

The build copies the existing Python source and stdio launcher into a
self-contained marketplace under `build/codex`. Edit the shared source under
`src/msrc_client/` and the Codex manifest and skill under `codex/`. After a
change, rerun the build and `codex plugin add msrc-client@msrc-local`, then start
a new session. If you move the checkout, run `codex plugin marketplace remove msrc-local`
to clear the old location, then rerun the build and registration commands
from the moved checkout.

### ChatGPT account package

From the root of this checkout, run
`python scripts/build-codex-plugin.py --profile chatgpt`.
Upload `build/chatgpt/msrc-client.zip` with Plugin Creator to create or update a
private ChatGPT plugin. The ZIP includes the MSRC references and can work from
public Microsoft sources or exported lookup results. Use the Codex setup
above for direct local MCP calls.

### 1. Claude Code plugin

Register this checkout as a single-plugin marketplace.

```text
/plugin marketplace add c:\path\to\msrc-client
/plugin install msrc-client@msrc-client
```

Restart the session. You get:

- the `msrc-client` skill (same `SKILL.md` as the repository root);
- `/msrc-fix <CVE|KB> [product regex]`, `/msrc-cve <CVE>`, `/msrc-kb <KB>`,
  `/msrc-recent [exploited] [Critical] [product] [since 30d]`;
- the `msrc` MCP server with the five `msrc_*` tools (`.mcp.json` starts
  `python ${CLAUDE_PLUGIN_ROOT}/scripts/msrc-mcp.py`; `python` must be 3.10+ on PATH).

Use it by asking normally ("what fixes CVE-2025-62215 on Windows 11 24H2?") or with a
slash command. Check with `/mcp` (server `msrc` connected) and `/plugin` (installed list).
Update with `/plugin update msrc-client@msrc-client` after pulling the repository.

### 2. MCP server (any host)

The server is `scripts/msrc-mcp.py` (or `msrc-mcp` after `pip install .`), stdio
transport, standard library only. Options: `--cache-dir DIR`, `--no-cache`,
`--timeout S`, `--retries N`, `-v`.

Claude Code without the plugin:

```bash
claude mcp add msrc -- python "C:/path/to/msrc-client/scripts/msrc-mcp.py"
# add --scope project to write it into the repository's .mcp.json instead of your user config
```

Claude Desktop, Cursor, Windsurf, VS Code and most other hosts take the same JSON shape
(file location differs per host; see the host's MCP documentation):

```json
{
  "mcpServers": {
    "msrc": {
      "command": "python",
      "args": ["C:/path/to/msrc-client/scripts/msrc-mcp.py"]
    }
  }
}
```

Codex CLI (`~/.codex/config.toml`):

```toml
[mcp_servers.msrc]
command = "python"
args = ["C:/path/to/msrc-client/scripts/msrc-mcp.py"]
```

Smoke test from a shell (three JSON-RPC lines in, three out):

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
 '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"msrc_search","arguments":{"exploited":true,"limit":5}}}' \
 | python scripts/msrc-mcp.py
```

Tool results come back as compact JSON text plus `structuredContent`. Protocol surface:
`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`
(`resources/list` and `prompts/list` answer empty). Logging goes to stderr only.

### 3. Claude API Tool Runner (your own application)

```bash
pip install "msrc-client[claude]"
ant auth login      # or set ANTHROPIC_API_KEY
```

```python
import anthropic
from msrc_client.claude_tools import TOOLS, SYSTEM_PROMPT, ask

# one-liner
print(ask("What fixes CVE-2025-62215 on Windows 11 24H2 x64? Give me the URL and SHA256."))

# or inside your own runner
client = anthropic.Anthropic()
runner = client.beta.messages.tool_runner(
    model="claude-opus-5-5",
    max_tokens=16000,
    system=SYSTEM_PROMPT,
    output_config={"effort": "high"},
    tools=TOOLS,
    messages=[{"role": "user", "content": "Which December 2026 CVEs are exploited and affect Windows Server 2025?"}],
)
final = runner.until_done()
print("".join(b.text for b in final.content if b.type == "text"))
```

`TOOLS` are `@beta_tool` functions whose signatures and docstrings generate the schemas;
they call the same `msrc_client.tools` code as the MCP server, so results are identical.
`msrc_client.claude_tools.configure(cache_dir=..., no_cache=...)` sets the shared HTTP
client. The adapter was import-tested with `anthropic` 2.20.0; a live Tool Runner run
needs credentials and was not part of this repository's tests.

### 4a. Skill, project-level, via `AGENTS.md` (or `CLAUDE.md`)

Add the repository to the project and point the project instructions at it. Agents that
read `AGENTS.md` (Claude Code, Codex, Cursor and others) will then load `SKILL.md` when a
task matches its description.

```bash
# inside the parent repository
git submodule add <this repository url> skills/msrc-client
git submodule update --init skills/msrc-client
```

Then add a row to the Skills table in the parent `AGENTS.md`:

```markdown
| Skill | Path | Use it when |
| --- | --- | --- |
| msrc-client | `skills/msrc-client` | The request mentions MSRC, Patch Tuesday, a Microsoft CVE or KB number, the Security Update Guide, CVRF/CSAF documents, which products a vulnerability affects, which KB fixes a CVE, supersedence or fixed builds, the Microsoft Update Catalog, or the download URL, size, SHA1/SHA256 and silent install command for a Microsoft update. Run `python skills/msrc-client/msrc.py <command>`; every fact must come from a command output. Pair with bigfix-skill to turn the result into a Fixlet. |
```

If the parent repository has a `CLAUDE.md` that only contains `@AGENTS.md`, nothing else
is needed. Commit the submodule pointer and the `AGENTS.md` change together.

### 4b. Skill, user-level, via `~/.agents/skills` and `~/.claude/skills`

Personal skills are available in every project when they sit under the user's skills
directories. The convention used here is to keep one copy in `~/.agents/skills/<name>`
and expose it to Claude Code through a per-skill link in `~/.claude/skills/<name>`.

Windows (PowerShell; junctions need no elevation):

```powershell
# 1. put the skill in ~/.agents/skills (clone, or junction to an existing checkout)
git clone <this repository url> "$HOME\.agents\skills\msrc-client"
#    or, to track a checkout inside another repository instead of cloning twice:
# New-Item -ItemType Junction -Path "$HOME\.agents\skills\msrc-client" -Target "C:\path\to\repo\skills\msrc-client"

# 2. expose it to Claude Code
New-Item -ItemType Junction -Path "$HOME\.claude\skills\msrc-client" -Target "$HOME\.agents\skills\msrc-client"

# verify
Get-Item "$HOME\.claude\skills\msrc-client" | Select-Object LinkType, Target
Get-Content "$HOME\.claude\skills\msrc-client\SKILL.md" -TotalCount 2
```

macOS / Linux:

```bash
git clone <this repository url> ~/.agents/skills/msrc-client
mkdir -p ~/.claude/skills
ln -s ~/.agents/skills/msrc-client ~/.claude/skills/msrc-client
```

Notes:

- Keep the directory name equal to the `name:` in `SKILL.md` (`msrc-client`) so the
  skill the agent lists matches the folder; a differently named link still works but is
  confusing.
- Restart the agent session after adding a link; skills are enumerated at start-up.
- A junction or symlink keeps one copy; `git pull` in `~/.agents/skills/msrc-client`
  (or in the checkout it points to) updates both locations. A plain copy must be
  recopied after each change.
- Remove with `Remove-Item "$HOME\.claude\skills\msrc-client"` (removes the junction
  only, not the target) or `rm ~/.claude/skills/msrc-client`.

Either way, the tool itself needs only `python <path>/msrc.py`; no install step is
required for the agent to run it. In this mode the agent should prefer
`msrc find-fix` and `msrc tool <name>` (tool-shaped output) over `vuln` + `downloads`.

### 5. CLI only

`python msrc.py <command>` or `pip install .` for the `msrc` entry point; see
[Commands](#commands). The `msrc tool` subcommand gives scripts the same compact JSON the
agents receive.

### How the surfaces relate

```text
src/msrc_client/tools.py        MsrcTools.{find_fix,vulnerability,kb,search,verify_url} + TOOL_SPECS
        |                 \                       \
  mcp_server.py        claude_tools.py        cli.py  (find-fix, tool)
  (stdio JSON-RPC)     (@beta_tool)           |
        |                     |            commands/*.md (slash commands run the CLI)
  plugin .mcp.json      your app             plugin skills/msrc-client/SKILL.md
```

Changing a tool's arguments means editing `TOOL_SPECS` in `tools.py` and the matching
`@beta_tool` signature in `claude_tools.py`; `tests/test_tools_and_mcp.py` checks the
names and schema keys stay aligned.

## Known gaps and assumptions

- The CSAF `/csaf/{id}` endpoint is documented only as an opaque `id`; the path form
  (`advisories/<year>/msrc_cve-<cve>.json`) was discovered from the CSAF provider
  metadata and verified live, not from Microsoft documentation.
- Update Catalog parsing depends on page markup that Microsoft can change without notice.
- Install commands for `.exe` packages are heuristics keyed on the catalog title; confirm
  against the KB article for production use.
- The Security Update Guide OData API (`/sug/v2.0`) is richer per product but undocumented;
  it is noted in `reference/msrc-cvrf-api.md` and not used.
