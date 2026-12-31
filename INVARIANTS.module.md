# Security Module Laws and Invariants

The laws the `security` module adds to catalyst's ten (the kernel's
`INVARIANTS.md`). This file extends the kernel's and never overrides it
(`MODULE-SPECIFICATION.md` §6.4).

## The law

- **SEC-L1 — Not checked is never clean.** A scan that did not finish says
  what it did not check, and is never reported as a clean result. A finding is
  closed because a complete scan no longer reports it, or by a person's
  decision; nothing else hides one.
- **SEC-L2 — A person accepts a risk.** Accepting a finding, calling it false
  or letting a red entry through is a person's decision, with a reason, and
  for a risk an end date. An agent proposes it, never makes it.
- **SEC-L3 — What is found stays private.** No finding, and no secret's value,
  goes to a public place: a commit, an issue, a pull request, a build log.
  Nothing about the project is sent anywhere to check it.

<!-- catalyst: end of the session brief -->

## The invariants

| Invariant | Law | Enforced by |
|---|---|---|
| INV-SEC-1 the project's settings choose among the module's tools, and never hold a command | SEC-L1 | `catalyst security`: the definitions are in its program; an unknown name or key stops it |
| INV-SEC-2 black wins over every decision; red waits for one, for at most a year at once | SEC-L2 | `catalyst security`: the tools list before a tool runs; `models` in every scan; `packages` and `licences` make a scan incomplete until this module checks them; `terms` and `destinations` in `publish-check` |
| INV-SEC-3 an exit code a definition does not list, a missing report, a missing tool or an old vulnerability list is an incomplete scan | SEC-L1 | `catalyst security scan` (exit `1`) |
| INV-SEC-4 a tool is the file its definition pins | SEC-L1 | `catalyst security`: its SHA-256, at installation and before each scan |
| INV-SEC-5 an accepted finding has its reason and its end date, at most 90 days away when critical or high, a year otherwise | SEC-L2 | the `Accepted` guard (`section_written: Decision`, `holds`); `catalyst security triage`; every scan, where a later date does not count |
| INV-SEC-6 a decision covers the advisories it was made on, and no later one | SEC-L2 | `catalyst security scan`: a new advisory reopens the finding |
| INV-SEC-7 a finding past its date is overdue | L1 | `due: Due`: `catalyst inbox`, `catalyst check` |
| INV-SEC-8 no secret's value is kept, not even hashed | SEC-L3 | `catalyst security`: the tools hide it, the record holds its rule and place |
| INV-SEC-9 a listed term, a person's data or a secret found in a publication is never shown | SEC-L3 | `catalyst security publish-check`: its kind and place only |
| INV-SEC-10 beside any module, naming none | L9 | `catalyst module audit`, in this module's CI |
| INV-SEC-11 an architecture or a layer that is missing or cannot be opened, or a system without fixes, is never a sound image | SEC-L1 | `catalyst security publish-check`: named as not checked (exit `1`), or blocking |
| INV-SEC-12 a pull request is let through for an old problem only when the commit it starts from has it too | SEC-L1 | `catalyst security gate`: what it cannot compare still blocks |
| INV-SEC-13 a released image is checked until a person ends its support | SEC-L2 | `catalyst security watch`; `catalyst security released --end` (exit `3`, reason kept) |
| INV-SEC-14 a model the machine's administrators refuse is never let through by the project | SEC-L2 | `catalyst security models`, `scan`, `gate`, `watch`; managed settings that cannot be read make them incomplete |
