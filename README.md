# catalyst-security

A [catalyst](https://github.com/cantica-tech/catalyst) process module with one purpose: having existing, mostly
open-source, tools check what a project produces. It contains no scanner of its own.

> **Status: 0.1.0, the first release.** It needs catalyst's kernel 0.143.0, the first that runs a module's own commands. The
> design is [design 36](https://github.com/cantica-tech/catalyst/blob/development/docs/design/36-security-module.md) in
> catalyst's repository.

## What it does today

| Command | What it does |
| --- | --- |
| `catalyst security setup` | Shows every download, then installs the tools once you agree |
| `catalyst security scan [path] [--changed]` | Checks the project, one path, or what changed since the last commit |
| `catalyst security scan --record` | Also keeps the findings, and closes those that are gone |
| `catalyst security publish-check <path>` | Checks the exact files about to be published, for who receives them |
| `catalyst security gate [<base>..<head>]` | Checks a pull request, and stops it for what it brings |
| `catalyst security watch [--record]` | The daily check: the project and the images already released, with today's lists |
| `catalyst security released [--end <version>]` | Lists the released images `watch` checks, or ends one's support |
| `catalyst security findings` | Lists the recorded findings, most severe first |
| `catalyst security triage <id> …` | Records a person's decision on one or several: accept until a date (at most 90 days away when critical or high, a year otherwise; renewable), or not a real problem |
| `catalyst security models` | Lists the AI models the project names, and whether each may be used here |
| `catalyst security tools` | Shows the tools of each check, and whether each works here |
| `catalyst security lists` | Shows the red and black lists |

Exit codes: `0` complete, nothing blocks; `1` something was not checked; `2` findings block; `3` it is asking you.

| Check | Tool used at first | What it reads |
| --- | --- | --- |
| Code | [Opengrep](https://github.com/opengrep/opengrep), with two rules | Source files and settings |
| Secrets | [Betterleaks](https://github.com/betterleaks/betterleaks) | The files and the whole git history |
| Dependencies | [OSV-Scanner](https://github.com/google/osv-scanner) | Lock files |
| Workflows | [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions |
| AI models | Opengrep, with this module's own list of model names | Source files, settings, and what an agent runs on |
| Personal data, hidden metadata | [Ferret Scan](https://github.com/awslabs/ferret-scan) | What is published |
| Listed terms, secrets | Betterleaks | What is published |
| Packages of a container image, how it is built | [Trivy](https://github.com/aquasecurity/trivy) | An image about to be published |

Ferret Scan can also check secrets, instead of Betterleaks or beside it.

**Not there yet:** the red and black lists of packages and licences. A scan says it is incomplete while one of them has
an entry.

## The AI models in use

`catalyst security models` lists every AI model the project's files name and says who allows it. Two lists decide, and
a model must pass both:

- **the project's own**, `models` in `security/lists.yaml`. Once `allowed` has an entry, any other model is red: it
  blocks until a person accepts it there, with a reason and an end date at most a year away. A black one blocks always;
- **this machine's**: Claude Code's managed settings (`availableModels`, `deniedModels`), read by Claude Code's own
  rules. They speak about Claude models only, and the project cannot let through what they refuse.

```yaml
models:
  allowed: ["claude-*", "text-embedding-3-*"]
  black: ["*-preview"]
```

An entry covers every spelling of a model: `claude-opus-5-6` is also `us.anthropic.claude-opus-5-6-v1:0`. With no list
at all, the answer is "not known": nothing blocks, and each scan says so. `scan`, `gate` and `watch` check the models
too; `gate` stops a pull request for a red model only when it brings it.

Limits: it sees the names written in the files, not a model chosen while the program runs, nor a family missing from its
list ([`rules/models.yaml`](src/catalyst_security/rules/models.yaml)). Names in documents are not counted as use.
Settings that Anthropic's servers deliver to Claude Code are not on the machine in a documented place, so they are not
read. A build machine usually has no managed settings: there, only the project's list decides. Nothing here stops a call
to a model as it happens.

## Before you publish

```sh
catalyst security publish-check dist/app-1.0.whl --audience public --to pypi.org
```

It takes the built files, not the project: metadata and generated pages exist only there. It opens every archive, reads
Word, Excel, PowerPoint and PDF documents, and looks for:

- **secrets**, which stop a publication for everyone;
- **listed terms**: customer names, unreleased products. The list stays in the criterion, and a message gives a term's
  number, never the term;
- **personal data**, except the public contacts you list. In code a build wrote (a script with a thousand characters on
  a line), numbers and words often look like it: there, only an email address stops the publication, and the rest is
  counted;
- **hidden metadata**: the author's name or a photograph's location. Program names are listed and stop nothing.

What stops it depends on who receives it (`public`, `customers` or `internal`), as `publish` says in `security.yaml`. A
file no tool can read, such as a compiled program, makes the check incomplete. It prints a checksum: publish those bytes,
not a new build. It cannot recognize a trade secret nobody has listed, nor read what a picture shows.

### A container image

```sh
catalyst security publish-check docker:my-app:1.2 --contents dist/sbom
catalyst security publish-check image.tar
```

It takes an image Docker holds, the file `docker save` or a build writes, or an image inside a release's files. Then:

- **every architecture** in it is checked, and one that is missing from the file is said;
- **every layer** is read. A file that a later layer deletes still reaches whoever pulls the image: its place says so;
- **known vulnerabilities** in its packages stop it when they are critical or high and a newer version fixes them. Those
  without a fix are listed. A system that no longer gets fixes stops it too;
- **how it is built** is listed: running as root, for example. Add `image-build` to `publish` to make it stop;
- the files of its system and installed packages (`publish.installed`) are searched for secrets and listed terms only. A
  word like `password` beside a value is counted there and stops nothing;
- `--contents <folder>` writes the list of what each architecture holds (SBOM, CycloneDX).

It prints the digest a registry will name the image by: push that one, not a new build. Add
`--refresh` when it says a list is missing or a day old: the list of vulnerabilities is about 160 MB, and 1 GB more for
an image that holds Java archives.
Limits: a program copied in without a package manager is not matched to its vulnerabilities, a base image named without
its digest is not reported, and a layer compressed with zstd is said to be unread.

## A pull request

```sh
catalyst security gate origin/main..HEAD
```

It checks the files the pull request's last commit holds, not those in your folder, and every commit it adds. What
blocks is what the pull request brings. A problem that was already there is listed as `there before` and stops nothing,
with one exception: a secret nobody has decided on stops everyone, as `block.secrets: always` asks. A secret that one
commit adds and a later one removes still stops it, because it would reach the history. Changing a line that already
had a problem makes that problem the pull request's. The gate records nothing.

## Every day

New flaws are found in code that did not change. `catalyst security watch` downloads today's lists, checks the project
and its whole history, then every image already released. It says what changed since the last record, which findings are
overdue, and which decisions end within 14 days. With `--record`, it also keeps what it finds. A flaw in an image that no
newer version fixes has no due date; its days start when a fix appears, and the check then says `fix available`.

For an image to be watched, keep the list of what it holds when you publish it:

```sh
catalyst security publish-check docker:my-app:1.2 --target <SCAN-id> --release 1.2
```

The list goes into the criterion, so the image itself is not needed again. Files the package lists do not name, and
secrets, were checked at publication and are not checked again. `catalyst security released --end 1.2 --reason "<why>"`
stops watching a version you no longer support; its list is kept.

## On GitHub

[`docs/github-actions.yml`](docs/github-actions.yml) does both: copy it into the project's workflows. It reads the
criterion with a read-only deploy key, and its log shows counts only. To make it stop a merge, require its job
`catalyst-security` in the branch's rules. The daily job records nothing, because its key cannot write: when it fails,
someone runs `catalyst security watch --record` on their machine.

## One interface for every tool

The project's setting only chooses, in `security/security.yaml` of its criterion:

```yaml
use:
  code: [opengrep]
  secrets: [betterleaks]        # or [ferret-scan], or both
  dependencies: [osv-scanner]
  workflows: [zizmor]
  models: [opengrep]
  terms: [betterleaks]
  personal-data: [ferret-scan]
  metadata: [ferret-scan]
  image-packages: [trivy]
  image-build: [trivy]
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
- **A decision covers what it was made on.** One limit: in a publication, another address or number put in the same file
  in the place of one called false is not seen as new, because no value is kept, not even hashed.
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
