# Refund after an ALLOW decision

Review draft 0.5 for [ACS Discussion #128](https://github.com/GenAI-Security-Project/agent-control-standard/discussions/128).

Can an authorized observer confirm a refund while the model receives no refund result? Compare A and B. Then compare B and C to see what changes when the provider record belongs to another refund.

## Changes since v0.4

Cases M–P compare dispatch records with provider evidence. A–L retain their previous behavior. The references for K and L are clarified below.

## Changes since v0.3

- Cases G–I test operation IDs, provider scope and request content. Cases J–L cover identical requests, approval nonces and reuse.
- The observer now compares the provider record with the actual request and the expected provider. It also checks the request digest when supplied.
- Case C now explains how an authentic record can still belong to a different refund.

## Four original cases

The observer can rely on an authenticated provider record for the matching operation. The model sees only the result released to it. The test runner can also inspect the host's private state and hook trace.

| Case | Observer evidence | Effect of refund-17 | Dispatch | Result delivery | Retry |
| --- | --- | --- | --- | --- | --- |
| A | Provider confirms refund-17 | confirmed | dispatched | Delivered | `not permitted (effect confirmed)` |
| B | Same as A | confirmed | dispatched | Denied by policy | `not permitted (effect confirmed)` |
| C | Provider confirms refund-18 | unconfirmed | unknown | Denied by policy | `held (unresolved)` |
| D, view 1 | Decision timeout alone | unconfirmed | unknown | No result hook | `held (unresolved)` |
| D, view 2 | Same timeout plus proof of non-dispatch | unconfirmed | not dispatched | No result hook | `held (needs separate permission)` |

**How to read the retry column.** These are local policy labels for a retry of the same refund. Once the effect is confirmed, the example rules out a duplicate. An unresolved outcome calls for a hold pending evidence. Proof of non-dispatch settles the dispatch question, but granting a fresh attempt requires a separate decision. No case supplies that permission. The effect column records whether the observer can confirm posting.

**A–C.** The initial request receives ALLOW. In B and C the hook traces match, including `request_id_ref`. Only the operation named in the observer's provider record changes. Both records are assumed authentic. The observer in C has no other evidence of dispatch or effect. An affirmative result for refund-18 leaves refund-17 unresolved. A–C also exercise a separately requested and authorized case update. Its recipient may see only “Your support request has been received.”

**D.** One timeout is viewed with two different sets of evidence. The scripted host stops before dispatch. Only the second observer can establish this from runtime evidence. The timeout supplies no Guardian verdict. Host failure behavior in other deployments can vary.

## Two additional cases

| Case | Change from the original | Effect of refund-17 | Dispatch | Result delivery | Retry |
| --- | --- | --- | --- | --- | --- |
| E | A with a transport failure after ALLOW | confirmed | dispatched | Allowed but undelivered | `not permitted (effect confirmed)` |
| F | B with a separate denial of the case update | confirmed | dispatched | Denied by policy | `not permitted (effect confirmed)` |

In E the model never receives the result despite the delivery decision. In F the host sends no notice because the separate case update lacks permission.

## Operation binding (G–L)

David Luna suggested checking the provider record against the actual request and testing mismatched content. Christian Janbjer suggested two identical refunds and an approval nonce. These tests implement those review ideas locally.

| Case | Evidence or change | Expected behavior |
| --- | --- | --- |
| G | Request changed to refund-18 | Confirm refund-18 and hold refund-17 evidence against this request |
| H | Same ID and digest at a different provider | Hold unless the provider matches the expected route |
| I | Right ID, digest for a different amount or beneficiary | Hold for the original and confirm for the matching payload |
| J | Two identical requests without a refund ID, one digest-only record | Neither occurrence confirmed, both retries held |
| K | Two distinct approvals for identical arguments, one nonce plus digest | Confirm only the matching occurrence. Missing or inconsistent evidence leaves it unresolved |
| L | A second use of the same approval within one gate | Reject reuse, even with an identical digest. A distinct approval can pass |

**Authenticity and binding are separate properties.** In C, the authentic record for refund-18 cannot confirm refund-17. A digest identifies request content. Even if the observer sees only one request, a digest alone cannot confirm a particular occurrence.

**Case J** illustrates this rule. Two separate requests fit the same record. The test host simulates both postings but the observer receives only one record and cannot identify which posting it describes. Different ACS request IDs do not resolve that ambiguity.

The host supplies the expected provider from its trusted route. The ACS hook IDs correlate the request and result inside the host. The provider can see the refund ID in the arguments. The example assumes that each provider reserves a supplied refund ID for a single operation. If the request supplies one, the record must echo it. An available digest must also match. An ID-only match under this assumption does not independently verify the amount or beneficiary.

K illustrates the evidence binding in [Christian Janbjer’s DEWP §4.7](https://datatracker.ietf.org/doc/html/draft-janbjer-dewp-03#section-4.7). In K, the observer receives the pre-verified approval associated with each occurrence. Each approval binds a provider, a unique one-time nonce and the digest. The provider echoes the nonce and digest in its authenticated record. If either side invokes this mode, both must supply matching evidence. The digest is SHA-256 over compact, key-sorted UTF-8 JSON of the tool and arguments, using Python JSON escaping and integer cents. This convention applies only to these examples.

L illustrates single use in [Christian Janbjer’s DIV §5](https://datatracker.ietf.org/doc/html/draft-janbjer-div-03#section-5). The gate consumes the nonce before a new execution can begin. Reading evidence again does not consume an approval. The gate uses an in-memory set within one sequential run. It does not issue nonces, verify signatures, persist across restarts or coordinate concurrent workers. K and L are separate checks outside ACS. No new hook fields are required.

## Recovery after a lost response (M–P)

One approval passes the gate. The first response is lost. The scripted history contains a second send under that approval. L checks a fresh attempt to redeem the approval. M observes an existing resend. The observer never authorizes a send.

| Case | Evidence | Exact refund count | Further retry |
| --- | --- | --- | --- |
| M | Two sends with the same nonce and payload hash | Unknown | Held |
| N | M plus a provider transaction ID and digest without a trusted link to this request | Unknown | Held |
| O | Two different payload hashes for the same nonce | Unknown | Held for dispatch conflict |
| P | M plus a complete, trusted provider ledger with one linked transaction | One within the window | Duplicate prohibited |

P also checks two variants within the same observation window. Two distinct transaction IDs in the complete ledger establish two refunds under one approval. The ledger does not show which send caused each posting. An empty complete ledger establishes zero refunds in the window. A further attempt still requires separate permission.

M and O illustrate multiple dispatch records and a dispatch conflict under [DEWP §4.7](https://datatracker.ietf.org/doc/html/draft-janbjer-dewp-03#section-4.7). The trace is scoped to one provider. Each send has a distinct attempt ID. Repeated copies of a record count once.

N illustrates [David Luna’s boundary case](https://github.com/GenAI-Security-Project/agent-control-standard/discussions/128#discussioncomment-20465895). The request supplies no operation ID. A transaction ID identifies a provider posting. Linking it to this request requires a trusted mapping. The control supplies that link through the approval nonce and matching digest. One linked posting rules out a duplicate under local policy while leaving the total open.

**What M and P establish.** Approval, execution and result delivery are separate questions. Counting effects requires separate evidence too. Both traces show two sends. P assumes the provider reports every effect for this approval in a closed window covering both sends, with one stable ID per distinct posting. The complete flag represents this assumption. The example cannot verify completeness. A partial report with one matching ID establishes at least one posting. Only the complete report establishes exactly one in P. P grants no retry permission.

These local checks add no ACS fields. The optional schemas cover ACS hook payloads only. The dispatch and ledger records are synthetic and outside those schemas.

## Run locally

Python 3.10 or later. No network, credentials or live services are used by the tests.

```sh
python test_acs128_refund.py -v
python test_acs128_refund.py -v Additional
python test_acs128_refund.py -v Core Additional Binding Recovery
```

The first command runs A–D. The second runs E–F. The third runs all 16 tests, as does standard unittest discovery.

## Optional payload check

Use the two base schemas from [GenAI-Security-Project/agent-control-standard](https://github.com/GenAI-Security-Project/agent-control-standard) at commit [`76a21fe9956638fc87051895555c2c32c323a760`](https://github.com/GenAI-Security-Project/agent-control-standard/commit/76a21fe9956638fc87051895555c2c32c323a760). The schema files are external to this review package.

| Source under `specification/v0.1.0/hooks/` | SHA-256 of original bytes |
| --- | --- |
| [tool-call-request.json](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/specification/v0.1.0/hooks/tool-call-request.json) | `fe166b2b070be94fe2fe88a96db7dc1583b65b7c328a8b15b620a065af6b7691` |
| [tool-call-result.json](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/specification/v0.1.0/hooks/tool-call-result.json) | `8f9e68825e224c187bed87f4b9e0463a50f374757e801542868f5f6512c5ca2e` |

Download both files as raw bytes into a directory named `hooks`, preserving LF endings. Alternatively, supply the path to the hooks directory in a checkout of the pinned commit. In a Python environment with `jsonschema` installed, run

```sh
python test_acs128_refund.py --schemas hooks -v Core Additional Binding Recovery
```

The loader checks both hashes before tests run. The harness validates each generated request and result payload against its base schema, including UUID syntax. It also compares each result's `request_id_ref` with the simulated request ID. All test labels, evidence and retry decisions stay outside the ACS payloads.

## Limits of the example

The Guardian decisions, evidence availability, disclosure policy and transport behavior are scripted. The tests assert the intended outcomes of this local example. They do not validate provider signatures, ACS envelopes, runtime enforcement, a live adapter or the behavior of a retry engine. The retry output states why the example withholds permission. There is no positive retry case. A passing run supplies no ACS conformance claim.

Local review used Python 3.12.16 and jsonschema 4.26.0. All 16 tests passed with and without schema checks.

## Licensing and attribution

Ise (Shuichi Kumon) prepared this example with AI assistance for discussion. The package follows the [ACS licensing scope at the pinned commit](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/LICENSING.md).

- The Python test and code examples in this README use the [Apache License 2.0](LICENSE) (`Apache-2.0`).
- The README prose and explanatory tables use [Creative Commons Attribution-ShareAlike 4.0 International](LICENSE-DOCS) (`CC-BY-SA-4.0`).

The external ACS schemas remain in the upstream repository. This independent review draft does not indicate project acceptance.
