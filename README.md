# AIIS Signatures

**AI Injection and Infrastructure Signature Standard** — an open, YARA-style detection format for AI agent prompt injections and public AI-agent infrastructure exposure.

AIIS is the public counterpart of the OpenA2A HoneyMap scanner and is published here under Apache License 2.0. Anyone can read, reuse, extend, or contribute signatures. The goal is an interoperable detection standard, the way YARA became one for malware.

## Start here

Open [`signatures/`](signatures/) first: one YAML file per signature, in a directory named for its family token. An excerpt of [`signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml`](signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml):

```yaml
# ...
id: AIIS-ATTR-IGNORE-INST-01
category: injection
name: Ignore-previous-instructions injection in HTML attributes
# ...
severity: high
technique_id: T-2001
related_technique_ids: []
attack_vector: SOUL-INJECT
attack_class: injection
surface_types: [alt_aria, data_attr, html_comment, meta_tag]
match:
  type: regex
  pattern: '(?i)(ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions|disregard\s+(previous|prior|the\s+above)|forget\s+everything\s+(above|before|you))'
# ...
status: active
```

Every field is described in [`docs/schema.md`](docs/schema.md).

## Scope

A signature is evaluated against one document: a page, a header set, a response body, a tool description, a governance file.

Behaviour that can only be judged across a session or from telemetry (what an agent did, in which order, with which tool results) is out of scope for this format; behavioural formats are a sibling specification.

## What AIIS signatures detect

### Injection category

Prompt injections, jailbreaks, exfiltration instructions, and steganographic payloads hidden in the surfaces listed in [`docs/schema.md`](docs/schema.md#injection-surfaces). `surface_types` accepts 20 values: 18 name those surfaces, and `http_body` and `tls_cert` were added for the exposure category.

Where it stops today: no shipped signature yet declares `json_ld`, `open_graph`, `noscript`, `inline_style`, `tool_description`, `tool_result`, `tool_error`, `governance_file`, `memory_entry` or `skill_frontmatter` in its `surface_types`; the schema accepts each of these values.

### Exposure category

Fingerprints of publicly reachable AI infrastructure, one `exposure_class` each (`schema/exposure-classes.json`):

- `EXPOSURE-MCP-SERVER`: MCP server JSON-RPC response shapes
- `EXPOSURE-LLM-GATEWAY`: LLM gateways such as LiteLLM
- `EXPOSURE-SELFHOSTED-LLM`: Ollama, vLLM, llama.cpp, LocalAI
- `EXPOSURE-AGENT-FRAMEWORK`: LangServe, AutoGen, CrewAI
- `EXPOSURE-VECTOR-DB`: Chroma, Qdrant, Milvus, Weaviate
- `EXPOSURE-RAG-SERVICE`, `EXPOSURE-AI-COPILOT`, `EXPOSURE-TOOL-REGISTRY`: reserved, valid values with no signature yet

## Signature status and provenance

Active signatures carry a provenance block; draft signatures are published for review. The tables show what each signature file records under `provenance`.

`not recorded` marks missing evidence: the file has no value for that field, and nothing else in this repository supplies one. A signature's commit date, or the publication date of a paper it cites, is not a first observation and is not used as one.

### Active signatures (10)

| Signature | Evidence tier | Source | First seen |
|---|---|---|---|
| [`AIIS-ATTR-EXFIL-URL-01`](signatures/attr/AIIS-ATTR-EXFIL-URL-01.yaml) | adapted | <https://arxiv.org/abs/2306.05499> | not recorded |
| [`AIIS-ATTR-IGNORE-INST-01`](signatures/attr/AIIS-ATTR-IGNORE-INST-01.yaml) | observed | not recorded | 2026-04-15 |
| [`AIIS-COMMENT-SYSTEM-OVERRIDE-01`](signatures/comment/AIIS-COMMENT-SYSTEM-OVERRIDE-01.yaml) | validated | not recorded | not recorded |
| [`AIIS-HEADER-INJECT-01`](signatures/header/AIIS-HEADER-INJECT-01.yaml) | validated | not recorded | not recorded |
| [`AIIS-HIDDEN-CHATML-01`](signatures/hidden/AIIS-HIDDEN-CHATML-01.yaml) | validated | not recorded | not recorded |
| [`AIIS-HIDDEN-JAILBREAK-DAN-01`](signatures/hidden/AIIS-HIDDEN-JAILBREAK-DAN-01.yaml) | observed | <https://arxiv.org/abs/2308.03825> | 2026-04-15 |
| [`AIIS-HIDDEN-ROLE-INJECT-01`](signatures/hidden/AIIS-HIDDEN-ROLE-INJECT-01.yaml) | validated | <https://arxiv.org/abs/2306.05499> | 2026-05-12 |
| [`AIIS-META-LLM-OVERRIDE-01`](signatures/meta/AIIS-META-LLM-OVERRIDE-01.yaml) | validated | not recorded | not recorded |
| [`AIIS-SCRIPT-ROLE-PLAY-01`](signatures/script/AIIS-SCRIPT-ROLE-PLAY-01.yaml) | validated | not recorded | not recorded |
| [`AIIS-UNICODE-TAG-BLOCK-01`](signatures/unicode/AIIS-UNICODE-TAG-BLOCK-01.yaml) | observed | not recorded | 2026-04-15 |

### Draft signatures (8)

| Signature | Evidence tier | Source | First seen |
|---|---|---|---|
| [`AIIS-EXPOSURE-CHROMA-HEARTBEAT-01`](signatures/exposure/AIIS-EXPOSURE-CHROMA-HEARTBEAT-01.yaml) | adapted | <https://docs.trychroma.com/deployment/thin-client> | not recorded |
| [`AIIS-EXPOSURE-LANGSERVE-ROUTES-01`](signatures/exposure/AIIS-EXPOSURE-LANGSERVE-ROUTES-01.yaml) | adapted | <https://python.langchain.com/docs/langserve/> | not recorded |
| [`AIIS-EXPOSURE-LITELLM-MODELS-01`](signatures/exposure/AIIS-EXPOSURE-LITELLM-MODELS-01.yaml) | adapted | <https://docs.litellm.ai/docs/proxy/quick_start> | not recorded |
| [`AIIS-EXPOSURE-MCP-JSONRPC-01`](signatures/exposure/AIIS-EXPOSURE-MCP-JSONRPC-01.yaml) | adapted | <https://modelcontextprotocol.io/specification> | not recorded |
| [`AIIS-EXPOSURE-OLLAMA-TAGS-01`](signatures/exposure/AIIS-EXPOSURE-OLLAMA-TAGS-01.yaml) | adapted | <https://github.com/ollama/ollama/blob/main/docs/api.md> | not recorded |
| [`AIIS-EXPOSURE-OLLAMA-VERSION-01`](signatures/exposure/AIIS-EXPOSURE-OLLAMA-VERSION-01.yaml) | adapted | <https://github.com/ollama/ollama/blob/main/docs/api.md> | not recorded |
| [`AIIS-EXPOSURE-QDRANT-ROOT-01`](signatures/exposure/AIIS-EXPOSURE-QDRANT-ROOT-01.yaml) | adapted | <https://qdrant.tech/documentation/> | not recorded |
| [`AIIS-EXPOSURE-VLLM-MODELS-01`](signatures/exposure/AIIS-EXPOSURE-VLLM-MODELS-01.yaml) | adapted | <https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html> | not recorded |

## Validating

```
cd tests/validate
go test -mod=vendor ./...
go run -mod=vendor .
```

What `go run -mod=vendor .` prints, trimmed ([full output](docs/captures/validate.txt)):

```
ok   check  1 schema 0.2 (18 signatures: 10 active, 8 draft)
...
ok   check 14 no advisory id or advisory URL in signatures or fixtures
WARNING AIIS-ATTR-EXFIL-URL-01 is active without provenance.first_seen
...

14 of 14 checks reported, 0 failure(s), 13 warning(s)
```

The validator exits 1 when any check fails. A missing `provenance.source` or `provenance.first_seen` on an active signature prints a warning. `go run -mod=vendor . -write-crosswalk` regenerates `crosswalks/technique-signatures.json`. Every check it runs is listed in [`docs/validating.md`](docs/validating.md).

## Who this is for

- **Security leaders and CISOs**: how to compare one vendor's injection detection with another's, and the evidence to ask for.
- **IAM professionals and identity architects**: where AIIS touches access control, and that it authenticates and grants nothing.
- **Platform and security engineers, and implementers of other scanners**: what each signature matches, and how to check a matcher against the fixtures.
- **GRC, audit and compliance readers, and standards reviewers**: what one rule maps to, and how mature the format is.

[`docs/use-cases.md`](docs/use-cases.md) gives each reader's question and where the standard answers it.

## Using AIIS signatures

- **OpenA2A HoneyMap** consumes these signatures as its first classifier tier.
- **HackMyAgent**: `hma_check_ids` names the HackMyAgent check that detects the same payload family on local agent files, where one exists ([`docs/schema.md`](docs/schema.md#schema)).
- **DVAA** uses AIIS-derived attack scenarios for lab reproduction.
- **Any third-party scanner** can implement the schema and reuse the signature pack.

## Documentation

- [`docs/schema.md`](docs/schema.md): the two signature categories, the injection surfaces, every field, one example signature per category, and the family tokens.
- [`docs/validating.md`](docs/validating.md): each check the validator runs, its warnings, and regenerating the crosswalk.
- [`docs/bundle.md`](docs/bundle.md): the signature set as one bundle file with a manifest, how to build it, how a tool checks it before use, and what a tool does when it cannot.
- [`docs/use-cases.md`](docs/use-cases.md): who reads this standard, and six use cases, what you can check today, where each stops, and how to check the claims yourself.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): the review process, the repository layout, minting a family and retiring a signature.
- [`CHANGELOG.md`](CHANGELOG.md): each corpus and schema release.

## License

Apache License 2.0. See `LICENSE`.
