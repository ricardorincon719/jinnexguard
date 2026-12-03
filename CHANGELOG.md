# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-03

### Added

- `--sandbox` (CLI) and `sandbox=True` (MCP `assess_repo`): installs and runs
  the target inside a disposable QEMU/KVM virtual machine with no network, and
  reports what it tried to do, with evidence: connections and the data they
  carried, DNS lookups, files written outside its folder, processes left
  running and network tools it called. Dependencies are installed only from
  the official npm and PyPI registries; every other connection goes to a fake
  server inside the VM. New finding category `sandbox`. Linux with KVM only.
- MCP servers in the sandbox are started and asked for their tools the way an
  agent would. The report shows the live tool text and its fingerprint, the
  usual checks on that text, and whether it changed between two requests a
  few seconds apart.
- `jinnexguard-sandbox setup` builds the VM image on your machine from
  Debian's official cloud image (verified against its published hashes), and
  `jinnexguard-sandbox status` shows whether it is ready.

### Changed

- Scans without `--sandbox` work exactly as in 1.0.3; the target's code is
  still never run on your machine.

## [1.0.3] - 2026-11-12

### Added

- MCP tool descriptions fingerprint: a SHA-256 of every tool and parameter
  description written in the code, shown as an informational finding, plus a
  short one per file. Spacing, order and file names do not change it; any
  change to the wording does. Keep it when you approve a server and compare
  it after an update. Descriptions built or downloaded at runtime are not
  part of it, and neither are those in test files.
- Scheduled GitHub Actions workflows that make commits on their own with
  randomised content, which makes a repository look actively maintained.
- Documentation links: URL shorteners, and download buttons that lead to a
  site outside the repository and the usual code and package hosts.
- Reputation (`--online`): repositories with more forks than stars.

### Changed

- A shell script that only prints a `curl … | sh` suggestion with `echo` or
  `printf` is now reported at low severity instead of high. It stays high if
  the output is piped, redirected to a file or wrapped in `$(…)`.
- Repositories that match the new checks get new findings, so their exit code
  can be higher than with 1.0.2.

### Fixed

- A target such as `repos/flask` that is an existing local folder is scanned
  as that folder instead of being taken for the GitHub repository
  `repos/flask`. The report says so; use the full URL for the GitHub one.

## [1.0.2] - 2026-11-12

### Added

- Hosts named in the code: one informational finding lists the domains and
  public addresses that appear in URLs outside documentation, tests and
  comments. New finding category `network`.
- AI endpoint overrides: `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and similar
  variables set to a server that is not the model provider's, in code,
  installers, configuration and documentation. A bare IP address or plain
  HTTP ranks higher, and so does a committed `.claude/settings.json`, which
  takes effect when the folder is opened. Another known model provider or a
  local proxy is reported at low severity.

### Changed

- A repository that overrides an AI endpoint now gets new findings, so its
  exit code can be higher than with 1.0.1.
- Command line: running `jinnexguard` with no arguments prints the full help,
  with examples, instead of a one-line usage error. `--help` shows the same
  examples. The exit code is still 10.

## [1.0.1] - 2026-11-11

### Added

- MCP tool descriptions: in code that uses an MCP SDK (Python and
  JavaScript/TypeScript), the text a server sends to the model (tool
  descriptions, including Python tool docstrings, and parameter descriptions)
  is listed and checked on its own: invisible text, requests to hide something
  from the user, to override what the user asked or to skip confirmation,
  references to credential or agent-configuration files, system-style tags,
  requests to pass the conversation or secrets as an argument, and
  instructions about other tools. New finding category `mcp-tool`.
- Tool descriptions that are not written in the code: built by a call at
  runtime, or downloaded from the network.

### Changed

- A repository with an MCP server now gets new findings, so its exit code can
  be higher than with 1.0.0.

## [1.0.0] - 2026-10-26

First public release.

### Added

- `jinnexguard` command-line tool: scans a GitHub, GitLab, Codeberg or
  Bitbucket repository, a local folder, or an npm/PyPI package, and reports
  risk signals with evidence (file, line and snippet). It never runs the
  target's code.
- Checks for install-time scripts, dangerous patterns, credential theft and
  exfiltration, secrets in the code (masked in the report), AI agent
  configuration and instruction files, GitHub Actions supply-chain issues and
  package-name impersonation.
- Precompiled programs, libraries and kernel drivers committed to a
  repository, and whether the code or the agent instructions start them.
- `--history` to search the whole git history for secrets.
- `--online` for repository reputation from the GitHub API and, for a
  repository, a comparison with what it published to npm/PyPI.
- `npm:` and `pypi:` targets: compares the published artifact with its source
  repository at that version, using npm and PyPI provenance when it exists.
- `--json` output with an `untrusted_content` notice, and `--full` to list
  repeated findings one by one.
- Exit code with the highest severity found (`0`–`4`), or `10` when the scan
  failed or was incomplete.
- `jinnexguard-mcp`: MCP server (optional `mcp` extra) exposing the
  `assess_repo` tool to Claude Code, Codex, Cursor, Gemini CLI and other MCP
  clients.
- Support for Linux, macOS and Windows on Python 3.11 and later.

[1.1.0]: https://github.com/ricardorincon719/jinnexguard/releases/tag/v1.1.0
[1.0.3]: https://github.com/ricardorincon719/jinnexguard/releases/tag/v1.0.3
[1.0.2]: https://github.com/ricardorincon719/jinnexguard/releases/tag/v1.0.2
[1.0.1]: https://github.com/ricardorincon719/jinnexguard/releases/tag/v1.0.1
[1.0.0]: https://github.com/ricardorincon719/jinnexguard/releases/tag/v1.0.0
