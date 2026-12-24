# The signature bundle

The bundle is every signature file of one commit in a single file, with a manifest beside it. A tool that ships with these signatures can take a newer bundle between its own releases and check it before it uses it. This repository builds and verifies the pair; it does not serve it, and the built files are not committed.

## What the two files hold

`aiis-signatures-<version>.tar` is an uncompressed tar archive. It holds each file under `signatures/` byte for byte, under its repository path, sorted by path, and nothing else: no fixture, no schema, no retired id list.

`aiis-signatures-<version>.manifest.json` describes it:

| Key | Value |
|---|---|
| `manifestVersion` | `1`, the layout of the manifest itself |
| `bundleVersion` | the bundle's version, the `<version>` of both file names |
| `schemaVersion` | the `schema_version` every signature in the bundle carries; `0.2` today |
| `signatureCount` | the number of signatures in the bundle |
| `bundle` | the bundle file: its `file` name, its `size` in bytes and its `sha256` |
| `signatures` | one entry per signature file, in the bundle's order: `id`, `path`, `size` in bytes and `sha256` |

Every digest is SHA-256 in lowercase hex. A signature's digest is that of the file as it is in the repository, so `shasum -a 256 signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml` prints the value the manifest lists for it.

## Building

```
cd tests/validate
go run -mod=vendor . -bundle ../../dist
```

The command runs the validator's checks first ([`validating.md`](validating.md)), verifies the pair it built, and then writes both files into the directory. It writes nothing when a check fails. The version is `git describe --tags --always --long` of HEAD, and the command refuses to build while a file under `signatures/` or `retired-ids.yaml` differs from HEAD, because no commit would name what is bundled. `-bundle-version <version>` names the bundle instead and lifts that refusal.

Building twice from one commit, with one version, gives the same two files byte for byte. The archive's order, owner, mode and modification time are fixed, and neither file holds a date or anything of the machine that built it.

## Checking a bundle before use

```
cd tests/validate
go run -mod=vendor . -verify-bundle <bundle> -manifest <manifest>
```

The command reads the bundle, the manifest and a retired id list, and nothing else; it opens no network connection. The list is `retired-ids.yaml` of the checkout, or the file given with `-retired`. It prints one line starting `ok   bundle` and exits 0, or one line starting `REFUSED` that ends with the reason and exits 1. It refuses:

- a bundle whose size or digest is not the manifest's, which one changed byte anywhere in the bundle causes; the archive is not opened before this has passed;
- a signature file whose size or digest is not the one the manifest lists for it, a file the manifest does not list, a listed file the bundle lacks, and a `signatureCount` that is not the number of entries;
- a `schemaVersion` the verifier does not know (it knows `0.2`), and a signature whose `schema_version` is not the manifest's;
- an id in the retired id list, whether the manifest lists it or a signature file carries it. An id is never reused, so such a bundle is older than the list or wrong;
- a manifest it cannot read as written: another `manifestVersion`, an unknown key, text after the document;
- a bundle, a manifest or a retired id list that is missing or unreadable.

A tool that makes these checks in its own code makes all of them, against the retired id list of the release it shipped with and the schema versions it can read. The reference is [`tests/validate/bundle.go`](../tests/validate/bundle.go).

## When a bundle does not verify

A tool that cannot verify a bundle keeps the set it already has. That covers a refusal and a check that could not be made, such as a manifest that did not arrive. The tool uses no part of the refused bundle and does not fall back to an empty set.

## What the manifest does not show

The manifest is not signed. The checks show that a bundle is the one a manifest describes, not who wrote the manifest, so a manifest is as trustworthy as the channel it arrived on. A signature over the manifest is a later step. The version names a bundle and does not order two of them: nothing here tells a tool which of two bundles is the newer.
