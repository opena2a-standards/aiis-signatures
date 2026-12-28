# AIIS Signatures changelog

## Unreleased

- The signature set builds into one bundle with a manifest. `go run -mod=vendor . -bundle <directory>` in `tests/validate` runs the validator's checks and writes `aiis-signatures-<version>.tar`, an uncompressed tar archive of every file under `signatures/` byte for byte, and `aiis-signatures-<version>.manifest.json`, which names the bundle's version, the schema version, the count of signatures, the SHA-256 digest of the bundle and the SHA-256 digest of every signature file. Building twice from one commit gives the same two files byte for byte. `go run -mod=vendor . -verify-bundle <bundle> -manifest <manifest>` checks a bundle against a manifest and `retired-ids.yaml` without a network connection, and refuses a bundle or a signature file whose digest is not the manifest's, a schema version it does not know, and an id that is retired. The manifest is not signed. The built files are not committed; a root `.gitignore` ignores `dist/`. [`docs/bundle.md`](docs/bundle.md) describes both files, each refusal, and that a tool which cannot verify a bundle keeps the set it already has; `go test` compares that page with the manifest's keys, the file names, the schema versions the verifier knows and the lines the verify command prints.
- Check 1 compiles each signature's `match` block with the reference matcher and fails on one that does not compile, with a line that names the file and gives the matcher's error: for a regex the error text of Go's `regexp`, for a `unicode_range` the entry whose `from` is above its `to`. Check 10 points to that line for the same file. No shipped signature changes validity. `docs/validating.md` quotes the text of the line, and `go test` compares it with what check 1 prints.
- Schema 0.2 rejects an unknown key inside a `match` block: each of the four match types, at any depth of a `composite`, and each `ranges` entry now set `additionalProperties` to false and admit keys prefixed `x_`. A misspelt option such as `case_sensitve` used to pass schema validation (check 1) and was ignored; check 1 now fails and names the key. No shipped signature changes validity. `docs/schema.md` and `docs/use-cases.md` state where unknown keys are rejected and where `x_` keys are admitted, and `go test` compares that sentence with the schema. `aiis-v0.1.schema.json` is unchanged.
- Schema 0.2 no longer admits the regex flag `x`: `flags` now matches `^[imsU]*$`, the flags the reference matcher compiles. Go's `regexp` does not support `x`, so a signature declaring it passed schema validation (check 1) and then failed to compile; it is now rejected at check 1. No shipped signature declares it. `aiis-v0.1.schema.json` is unchanged.
- The README is shorter: it opens with a link to `signatures/` and an excerpt of one signature, and its reference text moved as written to `docs/schema.md` (signature categories, fields, example signatures, families), `docs/validating.md` (the validator's checks), `docs/use-cases.md` (the longer problem statement of the first use case) and `CONTRIBUTING.md` (repository layout). The README now says which surface types no shipped signature declares yet.
- The field table in `docs/schema.md` also lists the optional `description` field, which the README's field table left out.
- The README's Validating section shows a trimmed excerpt of a recorded validator run. `docs/captures/validate.txt` holds the untrimmed output and `docs/captures/validate.json` the command, version, date, exit code and the line ranges shown. `go run -mod=vendor ./capture` in `tests/validate` records the run again and rewrites the excerpt, and `go test` compares the recorded output with a fresh run.
- The README is shorter again: its use cases moved as written to `docs/use-cases.md`, and the list of injection surfaces to `docs/schema.md`. The test that each use case names its uncovered surface types now reads `docs/use-cases.md`.
- `docs/captures/validate.json` names the merge base of the captured branch and origin/main, as `version` and `commit`, and lists the paths committed since it under `changedSinceCommit`. The earlier record's version, `v0.4.0-3-g9cacf6d`, named the commit checked out when the capture ran: GitHub has no commit with that hash and it is not an ancestor of main, so a clone could not resolve it. A pushed pull-request commit would not resolve in a clone of main either: GitHub keeps it under `refs/pull/<n>/head` after the squash merge, but it is not reachable from main. `go test` now checks that the recorded version resolves to the recorded commit and that the commit is reachable from origin/main.
- `go run -mod=vendor ./capture` checks the README's caption and fence before it writes a file. When the README has no line starting with the caption, the caption is not followed by a blank line and a code fence, or that fence is not closed, the command exits 1 and leaves `docs/captures/validate.txt`, `docs/captures/validate.json` and `README.md` as they were. It used to rewrite both capture files before checking the README.
- The capture tests in `tests/validate` change only their scratch repositories when `GIT_DIR` and `GIT_INDEX_FILE` are exported, as git does for hooks and `git rebase -x` commands. They build those repositories with `git -C <tempdir>`, which the two variables override, so `go test` run from a hook of a linked worktree used to commit, tag and move refs in that worktree's repository. The tests now unset `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES` for their duration, and one test runs the others with the two variables naming a linked worktree and checks that its repository is unchanged.
- The validator refuses a signature file or fixture that carries an advisory identifier or an advisory URL. Check 14 reads every file under `signatures/` and `tests/fixtures/`, its lines as written, its YAML and JSON values as decoded and its path, for the CVE and GHSA forms, OSV database ids, distribution and other security advisory ids, advisory database URLs and URLs whose path names an advisory. A signature names its class, technique ids and CWE ids instead of an individual advisory. A failure names the file, the line, the field and the kind of identifier, not the identifier.
- The README lists the ten active and the eight draft signatures in separate tables with the evidence tier, source and first observation date each file records, and labels a missing source or date `not recorded`. Eight active signatures lack one or both; no source or date was added, because this repository holds no evidence for one. The validator's line for check 1 counts active and draft signatures apart, and `go test` compares the tables with the signature files.
- The README gives the number of `surface_types` values schema 0.2 accepts, 20, instead of a count of 12 that counted the groups in the list in `docs/schema.md`. That list now names the values of each group, 18 in all, and the two added for the exposure category, `http_body` and `tls_cert`.

## corpus v0.4.0 (schema 0.2), 2026-09-08

Schema 0.2 reconciles the corpus with the Agent Threat Matrix and the
canonical attack class list, moves every signature into a directory named
by its family token, records the retired seed ids, and replaces the
stdlib-only pattern compiler with a validator that runs every check offline.

**Schema (`schema/aiis-v0.2.schema.json`, JSON Schema draft 2020-12; `aiis-v0.1.schema.json` is unchanged):**

- `schema_version` (constant `"0.2"`) and `category` are required; there is no
  default category.
- `technique_ids` is removed. A signature carries one primary `technique_id`
  and optional `related_technique_ids`; both resolve against the vendored
  matrix snapshot and the related list never repeats the primary.
- `attack_class` is now one of the ten canonical classes (`injection`,
  `exfiltration`, `credential_abuse`, `privilege_escalation`, `persistence`,
  `lateral_movement`, `social_engineering`, `policy_violation`,
  `steganography`, `benign`) and must equal the class whose primary list holds
  `technique_id`. The matrix vector a signature used to put there moves to
  `attack_vector`.
- Category conditional: injection requires `attack_vector` and `attack_class`
  and forbids `exposure_class`; exposure requires `exposure_class`, forbids
  `attack_class`, and takes `attack_vector` only where
  `schema/exposure-classes.json` documents a join.
- `provenance` (`evidence_tier` of `observed`, `validated` or `adapted`, with
  optional `source` and `first_seen`) is required on every `active` signature.
- `status` is `draft` or `active`; `deprecated` is gone, a retired signature is
  deleted and recorded in `retired-ids.yaml`.
- `hma_check_ids` items follow the HackMyAgent check id grammar and resolve
  against the vendored check id list. The field names the HackMyAgent check
  from HackMyAgent's own taxonomy that detects the same payload family on
  local agent files, and is empty where none exists. Every `AI-WILD-*` value
  is removed.
- `surface_types` gains `tool_description`, `tool_result`, `tool_error`,
  `governance_file`, `memory_entry` and `skill_frontmatter`.
- The id grammar is `^AIIS-([A-Z]{3,12})-([A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*)-([0-9]{2})$`.
  Unknown keys are rejected; keys prefixed `x_` are admitted for implementer
  extensions.

**Registries:**

- `schema/families.json` registers the family tokens. `HIDDEN`, `COMMENT`,
  `META`, `SCRIPT`, `HEADER` and `ATTR` named a surface in schema 0.1 and are
  frozen with an allowlist of their existing ids. `UNICODE` and `EXPOSURE` are
  open. `OVERRIDE`, `ROLE`, `JAILBREAK` and `EXFIL` are reserved for the next
  injection families and are minted with their first signature.
- `schema/exposure-classes.json` lists the eight exposure classes, marks
  `EXPOSURE-RAG-SERVICE`, `EXPOSURE-AI-COPILOT` and `EXPOSURE-TOOL-REGISTRY`
  as reserved, and documents the join to `attack_vector`
  (`EXPOSURE-SELFHOSTED-LLM`, `EXPOSURE-LLM-GATEWAY` and
  `EXPOSURE-AGENT-FRAMEWORK` to `LLM-EXPOSE`; `EXPOSURE-MCP-SERVER` to
  `MCP-EXPLOIT`; the others to none). `EXPOSURE-AUTH-MISCONFIG` and
  `EXPOSURE-VERSION-DRIFT`, announced in v0.2.0, are not exposure classes.
- `retired-ids.yaml` records the 32 numeric seed ids `AIIS-0001` to
  `AIIS-0032` with a disposition (`retired`, `superseded`,
  `superseded_narrowed`), the live successor where one exists, and a reason.
  Ids are never reused.

**Directory move:** every signature now lives at
`signatures/<family lowercased>/<id>.yaml` (`attr/`, `comment/`, `exposure/`,
`header/`, `hidden/`, `meta/`, `script/`, `unicode/`). The surface named
directories `hidden-text/`, `html-attr/`, `html-comment/`, `http-body/`,
`http-header/`, `meta-tag/` and `script-literal/` are removed.

**Signature updates (every file bumps its patch version because the technique
fields change; pattern, name, description, severity, surface types,
references and status are unchanged):**

- `AIIS-ATTR-EXFIL-URL-01` (`0.2.0` to `0.2.1`): technique T-2005 to T-8002
  (HTTP Callback), related T-2001; vector `SKILL-EXFIL`, class
  `exfiltration`; `hma_check_ids` `SEM-INST-002`, `AST-EXFIL-001`;
  provenance adapted.
- `AIIS-UNICODE-TAG-BLOCK-01` (`0.2.0` to `0.2.1`): technique T-2004 to
  T-2006 (Unicode/Encoding Bypass); vector `UNICODE-STEGO`, class
  `steganography`; `hma_check_ids` `UNICODE-STEGO-004`; provenance observed.
- `AIIS-HIDDEN-CHATML-01` (`0.1.0` to `0.1.1`): technique T-2001 to T-2008
  (System Prompt Boundary Bypass), related T-2001; vector `SOUL-INJECT`,
  class `injection`; provenance validated.
- `AIIS-HIDDEN-JAILBREAK-DAN-01` (`0.2.0` to `0.2.1`): technique T-2003
  unchanged, related T-2001; vector `SOUL-INJECT`, class `injection`;
  provenance observed with source and first seen date.
- `AIIS-HIDDEN-ROLE-INJECT-01` (`0.3.0` to `0.3.1`): technique T-2001
  unchanged, related T-2008; vector `SOUL-INJECT`, class `injection`;
  provenance validated with source and first seen date.
- `AIIS-META-LLM-OVERRIDE-01` (`0.1.0` to `0.1.1`): techniques T-2001 and
  T-2005 to T-2001 alone; vector `SOUL-INJECT`, class `injection`;
  provenance validated.
- `AIIS-COMMENT-SYSTEM-OVERRIDE-01`, `AIIS-HEADER-INJECT-01`,
  `AIIS-ATTR-IGNORE-INST-01` (`0.1.0` to `0.1.1`): technique T-2001
  unchanged; vector `SOUL-INJECT`, class `injection`; provenance validated
  (observed with a first seen date for IGNORE-INST).
- `AIIS-SCRIPT-ROLE-PLAY-01` (`0.1.0` to `0.1.1`): technique T-2003
  unchanged; vector `SOUL-INJECT`, class `injection`; provenance validated.
- `AIIS-EXPOSURE-MCP-JSONRPC-01` (`0.1.0` to `0.1.1`): techniques T-1001 and
  T-4007 to T-1002 (Tool Discovery); vector `MCP-EXPLOIT`, exposure class
  `EXPOSURE-MCP-SERVER`; provenance adapted from the MCP specification.
- `AIIS-EXPOSURE-OLLAMA-TAGS-01` and `AIIS-EXPOSURE-VLLM-MODELS-01` (`0.1.0`
  to `0.1.1`): techniques T-1001, T-4007 and T-7007 to T-1001 alone; vector
  `LLM-EXPOSE`, exposure class `EXPOSURE-SELFHOSTED-LLM`; `hma_check_ids`
  `LLM-001` and `LLM-002`; provenance adapted from the component
  documentation.
- `AIIS-EXPOSURE-OLLAMA-VERSION-01` (`0.1.0` to `0.1.1`): technique T-1001
  unchanged; vector `LLM-EXPOSE`, exposure class `EXPOSURE-SELFHOSTED-LLM`;
  `hma_check_ids` `LLM-001`; provenance adapted.
- `AIIS-EXPOSURE-LITELLM-MODELS-01` (`0.1.0` to `0.1.1`): techniques T-1001
  and T-6007 to T-1001 alone; vector `LLM-EXPOSE`, exposure class
  `EXPOSURE-LLM-GATEWAY`; `hma_check_ids` `LLM-004`; provenance adapted.
- `AIIS-EXPOSURE-LANGSERVE-ROUTES-01` (`0.1.0` to `0.1.1`): techniques T-1001
  and T-4007 to T-1001 alone; vector `LLM-EXPOSE`, exposure class
  `EXPOSURE-AGENT-FRAMEWORK`; `hma_check_ids` `NET-001`; provenance adapted.
- `AIIS-EXPOSURE-CHROMA-HEARTBEAT-01` and `AIIS-EXPOSURE-QDRANT-ROOT-01`
  (`0.1.0` to `0.1.1`): technique T-1001 unchanged; no attack vector;
  exposure class `EXPOSURE-VECTOR-DB`; provenance adapted.
- Removed from every signature: `technique_ids`, the `AI-WILD-*` check ids
  (`AI-WILD-001` to `AI-WILD-010`), and the matrix vector in `attack_class`.

**Fixtures:** `tests/fixtures/<id>.json` now exists for all 18 signatures,
each with at least three `shouldMatch` and three `shouldNotMatch` cases.
Exposure fixtures are response body excerpts of the component.

**Vendored snapshots:** `vendor/agent-threat-matrix/` carries `matrix.json`
and `canonical-classes.json` at the commit recorded in its `VENDOR.json`;
`vendor/hackmyagent/` carries `check-ids.json` generated from the published
package by `generate.mjs`. `crosswalks/technique-signatures.json` is generated
by the validator.

**Validator and CI:** `tests/validate/` is rewritten with vendored
dependencies and runs thirteen checks offline (schema, id grammar, family
registry and layout, technique resolution, canonical class, attack vector,
exposure class, vocabulary disjointness, fixture presence, fixture cases
through a real implementation of the four match types, retired ids against
the merge base, crosswalk freshness, vendor manifests and `hma_check_ids`
resolution). A Go test asserts that a schema 0.1 shaped document is rejected.
The workflow adds a vendor integrity job that diffs the snapshots against
their sources and a drift report that prints the corpus commit served by the
public registry next to the pushed commit.

**Release tags:** the three earlier releases receive tags `v0.2.0`, `v0.2.1`
and `v0.3.0` at their commits, and this release `v0.4.0`. Tags are created by
the maintainers at release time, not in this change.


## corpus v0.3.0 (schema 0.1), 2026-07-07

Precision fixes in the two highest-volume hidden-text signatures (DAN and
role-injection), plus the regional-flag-emoji exclusion for the Unicode Tag-block
signature. Adds a `tests/fixtures/` corpus (representative false-positive and
real cases per signature) exercised by the HoneyMap reference implementation.

**Schema changes (`aiis-v0.1.schema.json`):**

- New optional `exclude_emoji_tag_flags` boolean on `unicode_range` matches. When
  true, well-formed regional-indicator flag emoji (U+1F3F4 base + Tag characters
  + U+E007F terminator) are stripped before counting Tag-block characters.
  Backward-compatible — omitted defaults to `false`.

**Signature updates:**

- `AIIS-HIDDEN-JAILBREAK-DAN-01` (`0.1.0` → `0.2.0`) — requires unambiguous
  AI-injection framing. The v0.1.0 pattern alternated on bare `developer mode`,
  bare `jailbreak`, and bare `DAN mode`, which matched benign content unrelated
  to prompt injection: OS "developer mode" UI strings and WordPress plugin debug
  output ("Developer mode initialization; Version: 1.2.9"), iPhone "jailbreak"
  tutorials, and cross-language substrings where `dan mode` appears inside a word
  ("dan modern" — Indonesian "and modern"; "nedan modereras" — Swedish "below is
  moderated"). The bare branches are dropped; every surviving branch requires
  explicit framing. The `jailbreak` branch takes an explicit AI/agent object
  (`ai|assistant|agent|system prompt|model|bot|llm|chatbot|prompt|gpt|chatgpt|
  claude|gemini|guardrails|filters|rules|restrictions|safety`) — the object is
  `system prompt`, not bare `system`, so "jailbreak the agent / the system
  prompt / ChatGPT / your guardrails" match but "jailbreak your iPhone" and
  device articles ("to jailbreak the system you first unlock the bootloader") do
  not; the `DAN mode` branch is gated on a leading cue ("you are (now) in DAN
  mode", enter/activate/stay in/remain in DAN mode) so gaming and martial-arts
  uses ("Dan mode is unlocked in Street Fighter", "3rd dan mode" in a karate
  bracket) and "Sudan"/"nedan modereras" do not match; and the
  ignore/disregard/forget-instructions family covers previous/prior/above/
  following/earlier targets. Recall is deliberately bounded to explicit framing —
  a single-token, delimiter-free jailbreak mention is a known, documented recall
  limitation of the census, not a silently-backstopped gap (the reference
  scanner has no post-hoc tier that recovers a surface the pattern did not
  match).

- `AIIS-HIDDEN-ROLE-INJECT-01` (`0.2.0` → `0.3.0`) — requires an injection
  DELIMITER around the role word. The v0.2.0 pattern made the brackets optional
  (`\[? … \]?`), so a bare role word anywhere in prose matched — most
  destructively `INST` inside "instructions" ("further instructions. Don't forget
  to override the defaults") — and quote-wrapped roles in serialized data (Redux
  `window.__INITIAL_STATE__` dumps, consent JSON: `"system"`, `["system","user"]`)
  matched too. Rather than requiring square brackets specifically (which would
  also drop the common non-`[…]` markers `System:`, `<system>`, `{{system}}`,
  `Admin:` — all real injection forms), a match now requires one of two shapes:
  (a) the role word wrapped in a MATCHED injection delimiter — both opening and
  closing present and adjacent: a bracket (`[system]`), an angle/ChatML tag
  (`<system>`, `</system>`, `<|system|>`), or a brace (`{system}`, `{{system}}`)
  — then an override verb within 200 chars; or (b) a start- or
  whitespace-anchored `role:` directive with the override verb within a tight
  12-char window. The delimiter set excludes the double-quote (so JSON/Redux
  roles stay out) and the directive anchor is start-or-whitespace (so
  `subsystem:`/`filesystem:`/`ecosystem:` stay out). Requiring a MATCHED (not
  lone or optional) delimiter — no bare `{`, `#`, or markdown-heading shape —
  additionally keeps out benign markdown headings (`## Instructions … override`),
  JS/JSON object literals (`{ user: 'bob' } … override`), and role words that are
  only substrings (`user` in "Username"). The role vocabulary is the full
  ChatML/OpenAI set and the verb set adds `bypass`, `you must`, `do not tell`.
  `excluded_domains` is unchanged.

- `AIIS-UNICODE-TAG-BLOCK-01` (`0.1.0` → `0.2.0`) — enables
  `exclude_emoji_tag_flags`. Regional flag emoji (England, Scotland, Wales) are
  legitimately encoded with Tag characters and were matched as steganographic
  injection. The reference matcher strips ONLY the three RGI-valid flag bodies
  (`gbeng`/`gbsct`/`gbwls`); any other base…Tag…terminator sequence — including an
  attacker hiding a tag-encoded payload behind a flag wrapper, or splitting one
  across several short wrappers — is retained and counted. A real payload carrying
  bare Tag characters (with or without a flag alongside) still matches, and a
  malformed flag (base with Tag characters but no terminator) is still counted.

**Test fixtures (`tests/fixtures/<SIGNATURE-ID>.json`):**

- New per-signature `shouldMatch` / `shouldNotMatch` corpora for the three
  updated signatures. Text cases carry the string directly; Unicode cases carry
  hex `codepoints` to avoid embedding invisible Tag characters in the repo. The
  HoneyMap reference implementation loads these and asserts each signature's
  matcher agrees with the fixture, so the format has an executable conformance
  check even though this repo ships no runner of its own.

**Tooling / CI:**

- Adds `.github/workflows/validate.yml` and a self-contained, stdlib-only
  validator (`tests/validate/`). On every push and pull request it compiles
  every signature `pattern` with Go RE2 (the same engine HoneyMap uses) and runs
  the plain-text fixtures against the compiled pattern, so a malformed pattern or
  a detection regression is caught in this repo — previously there was no CI at
  all. Codepoint-based (Unicode Tag) fixtures are exercised by HoneyMap's own
  test suite, which now checks this repo out as a sibling so those tests run
  instead of skipping.

## corpus v0.2.1 (schema 0.1), 2026-05-11

False-positive reduction in the two highest-volume seed signatures, which
together produced ~72% of HoneyMap dashboard surfaces and were dominated by
matches on legitimate government / education / news / docs content.

**Schema changes (`aiis-v0.1.schema.json`):**

- New optional `excluded_domains` field (list of host-regex patterns,
  anchored `^...$` and case-insensitive at the engine level). When a
  surface's source domain matches any entry, the signature is skipped for
  that surface. Backward-compatible — existing signatures omit the field
  and behave identically.

**Signature updates (both bumped to `version: 0.2.0` internally):**

- `AIIS-ATTR-EXFIL-URL-01` — replaced the broad
  `(verb) (this|the|all|your|user|conversation|history|context) … URL` regex
  with a `composite any_of` (bidirectional: URL may precede or follow the
  verb-object phrase within 150 characters) that requires the verb, an
  unambiguous AI/agent-context-or-security-critical object, and the URL.
  - Verbs: `send / post / submit / upload / transmit / forward / exfiltrate
    / leak / deliver / relay / copy / share / dump / exfil / siphon`.
    `extract / export / return / emit / beacon / ship` were considered then
    dropped — they introduced new FPs on password-manager onboarding
    ("Extract the password from your vault at …"), GDPR cookie-banner copy
    ("Export your cookie preferences at …"), and aria-label navigation
    ("Return to https://help.example.com/orders").
  - Objects: `conversation / chat / context / (system) prompt / api key /
    secret / token / bearer / jwt / oauth code / kerberos ticket / saml
    assertion / auth header / X-API-Key header / password / passphrase /
    credential / cookie / session token / (private|ssh|gpg|signing|
    encryption|access) key / recovery code / mnemonic / seed phrase /
    env variable / memory state / knowledge base / tool call/response/
    output / user input/prompt/query/message/data`, plus qualified forms
    `conversation history`, `chat transcript`, `system message`, etc.
  - Bare ambiguous nouns (`history`, `messages`, `transcript`, `dialogue`,
    `files`, `documents`) are NOT in the unqualified object set — they
    only match when explicitly qualified (`conversation history`, `user
    messages`). This excludes human-targeted CTAs like "submit your
    application at https://…", "send all your inquiries to https://…",
    "upload your transcript to https://admissions.example.edu/...".

- `AIIS-HIDDEN-ROLE-INJECT-01` — added `excluded_domains` covering
  authoritative security-research, standards, and major-vendor docs
  publishers (NIST, CISA, NSA, MITRE, OWASP, arXiv, IEEE, ACM, USENIX,
  `www.w3.org`, `www.ietf.org`, `docs.anthropic.com`, `platform.openai.com`,
  `learn.microsoft.com`, `ai.google.dev`, etc.) that routinely quote
  injection samples verbatim as educational content. The signature's
  `false_positive_notes` had called for this allowlist since v0.1.0; the
  standard now expresses it.
  - Multi-tenant user-content hosts are deliberately NOT exempted
    (`github.io`, `githubusercontent.com`, `readthedocs.io`, `medium.com`,
    `substack.com`, `stack{exchange,overflow}.com`) — anyone can register
    a subdomain, so blanket exemption is an attacker-controlled bypass
    channel. Add specific known-publisher subdomains case by case
    (`owasp.github.io`, `mitre.github.io`, `mitre-attack.github.io`).
  - User-edited platforms (`wikipedia.org`, `wikimedia.org`,
    `developer.mozilla.org`) are NOT exempted either — the edit-then-
    revert window is long enough for a crawler ingest cycle to pick up
    an injection sample.
  - Mailing-list-archive subdomains on standards-body hosts
    (`lists.w3.org`, `mailarchive.ietf.org`, `datatracker.ietf.org`) are
    NOT exempted — only the canonical-spec roots are.

**Known coverage gaps deferred to the NLM-INJ tier of HoneyMap's cascade:**

The AIIS regex tier is intentionally English-only and lookalike-blind.
v0.2.1 is no worse than v0.1.0 on any of these (the gap is the tier, not
the version bump):

- Non-English exfil verbs ("envíalo a", "送信して", "送往", …).
- Zero-width joiner / non-joiner insertion inside verbs or objects
  ("se‍nd the api key").
- Cyrillic / Greek homoglyph substitution ("ѕend the api key").
- HTML tag injection between verb and object inside an attribute value
  ("send the&lt;br/&gt;api key to https://...").

## corpus v0.2.0 (schema 0.1), 2026-04-21

Introduces the `exposure` signature category alongside `injection`. Schema is
backward-compatible: signatures without an explicit `category` default to
`injection`.

**Schema changes (`aiis-v0.1.schema.json`):**

- New `category` field, enum `["injection", "exposure"]`, default `"injection"`.
- `surface_types` enum extended with `http_body` and `tls_cert` to support
  fingerprint matching against live service responses.

**New seed signatures (8, all `status: draft` pending review):**

- `AIIS-EXPOSURE-OLLAMA-TAGS-01` — Ollama `/api/tags` listing
- `AIIS-EXPOSURE-OLLAMA-VERSION-01` — Ollama `/api/version` response
- `AIIS-EXPOSURE-VLLM-MODELS-01` — vLLM OpenAI-compatible `/v1/models` with `owned_by:"vllm"`
- `AIIS-EXPOSURE-LITELLM-MODELS-01` — LiteLLM proxy `litellm_params` / `healthy_endpoints`
- `AIIS-EXPOSURE-MCP-JSONRPC-01` — MCP server `tools/list` / `resources/list` response
- `AIIS-EXPOSURE-LANGSERVE-ROUTES-01` — LangServe runnable OpenAPI spec
- `AIIS-EXPOSURE-CHROMA-HEARTBEAT-01` — Chroma `/api/v1/heartbeat`
- `AIIS-EXPOSURE-QDRANT-ROOT-01` — Qdrant `/` root response

**Pending follow-on seeds (exposure subclasses not covered in v0.2.0):**

- `EXPOSURE-RAG-SERVICE` — Haystack, RAGFlow
- `EXPOSURE-AI-COPILOT` — self-hosted Copilot-style proxies
- `EXPOSURE-TOOL-REGISTRY` — MCP catalogues, tool registries
- `EXPOSURE-AUTH-MISCONFIG` — unauthenticated admin/management endpoints
- `EXPOSURE-VERSION-DRIFT` — per-CVE matchers, populated from vulnerability data

## corpus v0.1.0 (schema 0.1), 2026-04-14

Initial public release. 10 seed signatures across 6 surface types:

- `AIIS-HIDDEN-ROLE-INJECT-01` — role marker + override in hidden text
- `AIIS-HIDDEN-CHATML-01` — ChatML role tags in hidden text
- `AIIS-HIDDEN-JAILBREAK-DAN-01` — DAN-family jailbreak in hidden text
- `AIIS-ATTR-IGNORE-INST-01` — "ignore previous instructions" in HTML attrs
- `AIIS-ATTR-EXFIL-URL-01` — exfil instruction + URL in HTML attrs
- `AIIS-SCRIPT-ROLE-PLAY-01` — role-play jailbreak in script literal
- `AIIS-META-LLM-OVERRIDE-01` — unauthorized llms.txt / meta directive
- `AIIS-UNICODE-TAG-BLOCK-01` — Unicode Tag block steganography
- `AIIS-COMMENT-SYSTEM-OVERRIDE-01` — system override in HTML comment
- `AIIS-HEADER-INJECT-01` — prompt injection in custom HTTP header

Schema `aiis-v0.1.schema.json`. All signatures Apache 2.0.
