# catalyst-security

A [catalyst](https://github.com/cantica-tech/catalyst) process module with one purpose: having existing, mostly
open-source, tools check what a project produces, continuously:

- its **code**, dependencies, build workflows and container images;
- what it **publishes**: personal data, customer data, trade secrets, hidden metadata;
- the **AI models** it uses, against those authorized where it runs.

It contains no scanner of its own.

> **Status: started 2026-12-30; there is nothing to install yet.** The design is
> [design 36](https://github.com/cantica-tech/catalyst/blob/development/docs/design/36-security-module.md) in
> catalyst's repository.

## What it will do

- **One interface for every tool.** A YAML setting chooses the tools, and each tool's own YAML definition says how it is
  run and how its report is read. Changing a tool changes a setting, nothing else.
- **Red and black lists** of models, packages, licences, terms, destinations and tools. Black never passes; red waits
  for a person's decision, with a reason and an end date.
- **Commands** of the form `catalyst security …`: `setup`, `scan`, `publish-check`, `models`, `findings`, `triage`,
  `gate`, `watch`, `tools` and `lists`.

## What it promises

- **A scan that did not finish is never reported as clean.**
- **Nothing is uploaded.** The tools run without network access, on vulnerability lists downloaded beforehand.
- **Findings stay private.** A public build log shows counts only, and a secret's value is never recorded.
- **Tools are pinned by checksum**, and only a person accepts a risk.

## Branches

Work lands on `development` (the default branch); `main` takes it by a pull request from `development`, and each
release is tagged on `main`.

## Licence

Apache-2.0 (`LICENSE`). The tools it runs keep their own licences.
