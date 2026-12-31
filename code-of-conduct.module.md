# Code of Conduct — `security` module contribution

> Composed into each deployment's `CODE-OF-CONDUCT.md` (`MODULE-SPECIFICATION.md`
> §6.2): the `## 3.` section below is inserted at the end of the deployed §3,
> and the `## 4.` section at the end of the deployed §4, each under a
> `### From module security` heading.

## 3. Standard document types

| Type | Folder | ID prefix | Grounded in |
|---|---|---|---|
| Scan target | `scan-targets/` | `SCAN-` | the rules it protects (`Protects`) |
| Security finding | `findings/` | `FIND-` | its scan target (`Target`) |

What each needs and when it closes: `Rules-of-Rules.md`, the module's part
(SEC-L1 to SEC-L3, `rr-SEC-001` to `rr-SEC-011`). The settings are
`security/security.yaml` and `security/lists.yaml` in the criterion.

## 4. Slash-command entry points

- `/security-setup [<path>]` — choose what is scanned and by which tools, and
  install the tools.
- `/security-scan [<path>] [--changed]` — have the chosen tools check the
  project, and record what they find.
- `/security-publish-check <path> [public|customers|internal]` — have the
  chosen tools check the exact files about to be published.
- `/security-models` — list the AI models the project names, and whether each
  may be used here.
- `/security-watch` — check the project and what was already released, with
  today's lists, and say what changed.
- `/security-triage <FIND-id>` — record a person's decision on a finding.

Each uses `catalyst security …`, the module's program. The first time on a
machine, catalyst asks whether to trust it (exit `3`): show what it printed,
and run `catalyst module trust security --yes` only once the user agrees.
Its exit codes: `0` complete and nothing blocks; `1` something was not
checked; `2` findings block; `3` it is asking the user.

Never write a finding, or where a secret is, in a commit, an issue, a pull
request or any other public place (SEC-L3).

When the user enters `/security-setup [<path>]`:

1. Run `catalyst security tools` and show which tools each check would use.
   Change `security/security.yaml` only as the user decides, and record the
   change in the journal (`catalyst journal append --command /security-setup
   --action update --artifact security/security.yaml --tier chore --file
   .criterion/security/security.yaml --intent "<why>"`).
2. Run `catalyst security setup`. It prints every download, and exits `3`:
   show it, and run it again with `--yes` once they agree.
3. Record what is scanned, when no `SCAN-` covers it yet. Ask who receives it
   (`Public`, `Customers` or `Internal`) and which rules ask for it to be
   safe; if none does, propose one and add it only with the user's assent.
   Ask also whether something reaches its users that the files declare as
   development only. Then `catalyst new SCAN --title "<title>" --field
   Protects=<rule IDs> --field Path=<path, . for all> --field
   Audience=<audience> [--field Ships=<what>] --command /security-setup
   --tier target --as <signer>`, and write its Description.
4. Offer the first scan (`/security-scan`).

When the user enters `/security-scan [<path>] [--changed]`:

1. Run `catalyst security scan [<path>] [--changed]`. When it says a public
   list is missing or too old, run it again with `--refresh`: it downloads
   the whole list and sends nothing about the project.
2. Report what blocks first, then what was not checked, then the rest in
   brief. Never call an incomplete scan clean, and never leave out what was
   not checked.
3. A new result may be a false alarm. Read the place it names, and say what
   you think and why. For a secret, say its rule and place, never its value;
   if it looks real, say first that it must be revoked (`rr-SEC-006`).
4. Ask whether to record the findings. Once they agree, run the same scan
   with `--record --as <signer>` (and `--target <SCAN-id>` when there are
   several). It also closes what a complete scan no longer reports.
5. Propose fixes, each as work of the module that governs the project.

Before a pull request is opened, run `catalyst security gate <base>..<head>`:
it judges only what the pull request brings, and records nothing. Report what
blocks and what was not checked. In a pull request's text, give counts at
most (SEC-L3).

When the user enters `/security-publish-check <path> [public|customers|internal]`:

1. Find what is really published: the built package, site, document or
   release files, never the project itself. Ask who receives it when no
   `SCAN-` says so, and where it goes. A container image is `docker:<name>`
   when Docker holds it, or the file it was saved to: build every architecture
   first, without pushing.
2. Run `catalyst security publish-check <path> --audience <audience> [--to
   <host>] [--target <SCAN-id>]`. A target keeps decisions from one version to
   the next. When it says a public list is missing or too old, run it again
   with `--refresh`. For an image, offer `--contents <folder>` (its SBOM).
3. Report what blocks, then what no tool could read. Never repeat a listed
   term, a person's data or a secret: name its place and kind.
4. Propose for each result: remove it from the source and build again; for an
   address or name published on purpose, an entry under `contacts`; for a red
   term, a decision under `accepted`; else `/security-triage`, after the same
   check with `--record`. Every change to the lists is the user's decision,
   and is recorded in the journal as in `/security-setup`.
   For a package with a fix, propose the newer version or a newer base image.
5. Once it exits `0`, publish those same bytes (an image, by the digest
   shown), with the user's explicit yes (L3). A new build is checked again.
   For a first publication to the public, say that a person should look at it
   too: the tools know patterns and listed terms, not every secret.
6. For an image, run the check of what is published with `--release <version>
   --target <SCAN-id>`: it keeps what the image holds, so that
   `/security-watch` checks it from then on.

When the user enters `/security-models`:

1. Run `catalyst security models` and show the models that are refused, then
   those nothing speaks about, then the rest in brief. Say that it sees only
   names written in the files.
2. When no list speaks about models, ask which ones the project may use, and
   propose the entries for `models`, `allowed`, in `security/lists.yaml`.
3. For a refused model, propose an allowed one that does the same work. For a
   red one the user may also decide to accept it, under `accepted` with a
   reason and an end date, at most a year away. What this machine's administrators refuse is theirs
   to change: never propose a way around it.
4. Every change to the list is the user's decision (SEC-L2), and is recorded in
   the journal as in `/security-setup`.

When the user enters `/security-watch`:

1. Run `catalyst security watch`. It downloads the public lists that are
   missing or too old, and sends nothing about the project.
2. Report what is new or came back, what now has a fix, what is overdue, the
   decisions that end soon, then what was not checked. For a released image, name its version:
   the fix is a new release, not a change to that one.
3. Ask whether to record it. Once they agree, run it again with `--record
   --as <signer>`.
4. When a version is no longer supported, `catalyst security released --end
   <version> --reason "<why>"` stops checking it. It exits `3`: run it again
   with `--yes --as <signer>` only once the user has decided.

When the user enters `/security-triage <FIND-id>`:

1. Show the finding (`catalyst view <FIND-id>`) and what you know about it:
   whether the weak code is reached, who receives it, and whether a fix
   exists.
2. Propose one of three: fix it; accept the risk until a date; call it a
   false positive. The user decides (SEC-L2).
3. For the last two, run `catalyst security triage <FIND-id> --accept --until
   <YYYY-MM-DD> --reason "<why>"`, or `--false-positive --reason "<why>"`. It
   shows the decision and exits `3`: run it again with `--yes --as <signer>`
   only once the user has confirmed it. A risk is accepted for at most 90 days
   when critical or high, a year otherwise; renewing it is a new decision.
