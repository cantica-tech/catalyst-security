# Rules of Rules — security module

> Module contribution (`MODULE-SPECIFICATION.md` §6.1): appended to the
> deployed `rules/Rules-of-Rules.md`, after the kernel's handbook, under
> `### From module security`. It never replaces kernel content.
> Its meta-rules are numbered in the module's namespace, `rr-SEC-NNN`.

This module has existing tools check what a project produces, and keeps what
they find. It detects nothing itself. What is checked is a **scan target**
(`SCAN-`); a problem found in it is a **finding** (`FIND-`). Which tools check
it, what blocks, and the red and black lists are the project's settings, in
its criterion: `security/security.yaml` and `security/lists.yaml`.

## The tier decides the artifact

A chore changes no rule's behaviour and has no artifact. Naming something to
keep safe, or no longer doing so, is a `SCAN-`; a problem found is a `FIND-`.
The fix itself is work like any other, under the module that governs it.

## 1. `rr-SEC-001` Every tool answers the same interface

A tool is used only through its definition: what it checks, its pinned
version, how it is run, what its exit codes mean, how its report is read and
how its severities translate. The definitions belong to the module, because
they say what runs on a person's machine. A project chooses among them by
name; changing a tool changes that one line.

## 2. `rr-SEC-002` An incomplete scan is not a result

A scan that could not check something says so and exits `1`. Whoever reports
it says what was not checked. Turning a check off (`[]`) is a choice, and
every scan repeats it.

## 3. `rr-SEC-003` One problem, one finding

A repeated result is matched to its record. A dependency is one finding for
each lock file it is in, whatever the number of its advisories. A finding is
`Fixed` only by a complete scan of the whole project that no longer reports
it, never by hand.

## 4. `rr-SEC-004` Only a person decides that a problem may stay

`Accepted` needs a reason and an end date; after it, the finding is open
again. The end is at most 90 days away for a critical or high finding, and a
year for the others; a person may accept it again as often as needed, looking
at it each time. `False positive` needs a reason. A decision on a dependency covers the
advisories known that day: a new one reopens it. An agent may propose either,
with its reasons, and records it only once the person has decided.

## 5. `rr-SEC-005` Blocking starts with what is new

A new finding as serious as `block.new`, and any secret nobody has decided
on, blocks. A finding already recorded is listed with its due date, and is
overdue after it. Recording a finding is not a decision to live with it. A
flaw in an image's package that no newer version fixes has no due date until a
fix appears: nobody could meet one.

## 6. `rr-SEC-006` A leaked secret is replaced, not only removed

A secret that reached a shared repository is known to others. Its finding
closes once the secret is revoked and replaced; removing it from the files
leaves it in the history, where the scan still finds it. Afterwards the
finding is `False positive`, its reason saying when the secret was revoked.

## 7. `rr-SEC-007` Black and red

What is on a black list is never used: the entry itself must change. What is
on a red list needs a decision under `accepted`, with its reason and its end, at most a year away; a later
one does not count. A person may let it through again after that.
An agent may propose an entry; it never removes one, nor lets one through.

## 8. `rr-SEC-008` What is published is checked as it leaves

A publication is checked in its final form, for the people who receive it,
and the bytes that were checked are the bytes that are published. A file no
tool can read makes the check incomplete, unless the settings name its kind
(`publish.not_read`). A container image is checked in every architecture and
every layer, deleted files included; a serious flaw in one of its packages
stops it when a fix exists, and is listed when none does. The list of terms is
itself confidential: it stays in the criterion, and a term is only ever named
by its number.

## 9. `rr-SEC-009` The Security Officer answers for it

The `Security Officer`, the role this module declares, accepts risks and
changes the tools and the lists. Anyone may scan and read the findings. The
record says who decided; a project that wants catalyst to refuse anyone else
governs its findings with a `WORKFLOW-`.

## 10. `rr-SEC-010` Checked again after it is done

A pull request answers for what it brings, in its files and in each commit it
adds; what was there before is the project's to fix. The project, and every
released image still supported, are checked again every day, because new flaws
are found in what did not change. A person decides that a release is no longer
supported; until then a flaw in it is fixed by a new release.

## 11. `rr-SEC-011` Only authorized AI models

An AI model is used only when every list that speaks about it allows it: the
project's, and that of the administrators of the machine. Where no list does,
the answer is "not known", and is said. A person may accept a red model until a
date, at most a year away; nobody here may accept one the administrators refuse. An agent keeps to
the same lists for the models it proposes and the sub-agents it starts.
