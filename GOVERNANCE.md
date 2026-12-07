# Governance

## Roles

- **Users** run pquantproxy and report problems.
- **Contributors** send issues, docs and code.
- **Maintainers** review and merge changes, cut releases and handle security
  reports. They are listed below and in `.github/CODEOWNERS`.

## Maintainers

| Name | GitHub | Area |
| --- | --- | --- |
| Project owner | sullom101 | Everything |

pquantproxy has one maintainer today. **We are looking for a second
maintainer and for outside reviewers of the cryptography** (the
countersignature binding, the key-set format and the wire formats in
`site/content/docs/reference/wire-formats.md`). If you can help, open an
issue or start a discussion.

## How decisions are made

- Most changes: one maintainer approval and green CI.
- Crypto changes (see [CONTRIBUTING.md](CONTRIBUTING.md#crypto-change-policy)):
  two maintainer approvals. While there is only one maintainer, a crypto
  change waits for a second reviewer from outside the project and the review
  is linked in the pull request.
- Bigger changes (new wire format version, dropped feature, new
  dependency): proposed in an issue, open for comments for at least a week,
  then decided by the maintainers. The decision and reasons go in the issue.
- If maintainers disagree, the project owner decides and writes down why.

## Becoming a maintainer

Contributors with a record of good reviews and changes over several months
can be nominated by a maintainer. Existing maintainers agree by consensus.

## Releases

Maintainers tag releases from `main`. The release workflow builds, signs and
publishes them; see [SECURITY.md](SECURITY.md#how-releases-are-signed).

## Changes to this document

Through a pull request approved by the project owner.
