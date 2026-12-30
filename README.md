# catalyst-security

A [catalyst](https://github.com/cantica-tech/catalyst) process module with one purpose: having existing, mostly
open-source, tools check what a project produces. It contains no scanner of its own.

> **Status: 0.1.0, not released.** It needs catalyst's kernel 0.143.0, the first that runs a module's own commands. The
> design is [design 36](https://github.com/cantica-tech/catalyst/blob/development/docs/design/36-security-module.md) in
> catalyst's repository.

## What it does today

| Command | What it does |
| --- | --- |
| `catalyst security setup` | Shows every download, then installs the tools once you agree |
| `catalyst security scan [path] [--changed]` | Checks the project, one path, or what changed since the last commit |
| `catalyst security scan --record` | Also keeps the findings, and closes those that are gone |
| `catalyst security findings` | Lists the recorded findings, most severe first |
| `catalyst security triage <id>` | Records a person's decision: accept until a date, or not a real problem |
| `catalyst security tools` | Shows the tools of each check, and whether each works here |
| `catalyst security lists` | Shows the red and black lists |

Exit codes: `0` complete, nothing blocks; `1` something was not checked; `2` findings block; `3` it is asking you.

| Check | Tool used at first | What it reads |
| --- | --- | --- |
| Code | [Opengrep](https://github.com/opengrep/opengrep), with two rules | Source files and settings |
| Secrets | [Betterleaks](https://github.com/betterleaks/betterleaks) | The files and the whole git history |
| Dependencies | [OSV-Scanner](https://github.com/google/osv-scanner) | Lock files |
| Workflows | [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions |

[Ferret Scan](https://github.com/awslabs/ferret-scan) can also check secrets, instead of Betterleaks or beside it.

**Not there yet:** checking what is published (personal data, customer data, trade secrets, metadata), container images,
AI models, a pull-request gate and a daily scan. Of the red and black lists, only `tools` is applied; a scan says it is
incomplete while another list has an entry.

## One interface for every tool

The project's setting only chooses, in `security/security.yaml` of its criterion:

```yaml
use:
  code: [opengrep]
  secrets: [betterleaks]        # or [ferret-scan], or both
  dependencies: [osv-scanner]
  workflows: [zizmor]
block: { new: high, secrets: always }
due: { critical: 7, high: 30, medium: 90 }
```

Each tool's own definition ([`src/catalyst_security/tools/`](src/catalyst_security/tools)) says which version is used,
how it is run, what its exit codes mean, how its report is read and how its severities translate. The definitions are
built into the module's program: they say what runs on your machine, so trusting the program covers them, and no shared
setting can add a command.

To add a tool, write its definition, add a bad and a good sample to `tests/test_tools.py`, and build the program. Code
is needed only when its report is not SARIF: a converter in `reports.py`.

## What it promises

- **A scan that did not finish is never reported as clean.** An unknown exit code, a broken report, a missing tool or a
  vulnerability list older than a day makes it incomplete, and it says what was not checked.
- **Nothing is uploaded.** Tools get a private copy of the files, none of your tokens, and no network on macOS and on
  Linux where the system allows it; elsewhere the scan says they were only told to stay offline. Vulnerability lists
  are downloaded whole.
- **Findings stay private.** They are kept in the criterion; a build log shows counts only, and a secret's value is
  never kept.
- **The project cannot hide a finding by itself.** Ignore comments and ignore files are switched off. One exception:
  zizmor has no way to refuse a `# zizmor: ignore` comment.
- **Tools are pinned by checksum**, checked when installed and before every scan, and only a person accepts a risk.

A clean result means that these tools, with these rules, found nothing. It does not mean that there is nothing.

## Working on it

```sh
python3 scripts/build_program.py            # after any change in src/: the program is committed
uvx --with pyyaml==6.0.5 pytest@9.2.0 -q tests
```

The tests that need a catalyst or the real tools are skipped without them; `tests/conftest.py` says how to give them.

## Branches

Work lands on `development` (the default branch); `main` takes it by a pull request from `development`, and each
release is tagged on `main`.

## Licence

Apache-2.0 (`LICENSE`). The tools it runs keep their own licences; `third_party/` holds PyYAML (MIT).
