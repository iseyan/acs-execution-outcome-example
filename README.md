# Refund after an ALLOW decision

Review draft 0.3 for [ACS Discussion #128](https://github.com/GenAI-Security-Project/agent-control-standard/discussions/128).

Can an authorized observer confirm a refund while the model receives no refund result? Compare A and B. Then compare B and C to see what changes when the provider record belongs to another refund.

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

## Run locally

Python 3.10 or later. No network, credentials or live services are used by the tests.

```sh
python test_acs128_refund.py -v
python test_acs128_refund.py -v Additional
```

The first command runs A–D. The second runs E–F. Standard unittest discovery collects both groups.

## Optional payload check

Use the two base schemas from [GenAI-Security-Project/agent-control-standard](https://github.com/GenAI-Security-Project/agent-control-standard) at commit [`76a21fe9956638fc87051895555c2c32c323a760`](https://github.com/GenAI-Security-Project/agent-control-standard/commit/76a21fe9956638fc87051895555c2c32c323a760). The schema files are external to this review package.

| Source under `specification/v0.1.0/hooks/` | SHA-256 of original bytes |
| --- | --- |
| [tool-call-request.json](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/specification/v0.1.0/hooks/tool-call-request.json) | `fe166b2b070be94fe2fe88a96db7dc1583b65b7c328a8b15b620a065af6b7691` |
| [tool-call-result.json](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/specification/v0.1.0/hooks/tool-call-result.json) | `8f9e68825e224c187bed87f4b9e0463a50f374757e801542868f5f6512c5ca2e` |

Download both files as raw bytes into a directory named `hooks`, preserving LF endings. Alternatively, supply the path to the hooks directory in a checkout of the pinned commit. In a Python environment with `jsonschema` installed, run

```sh
python test_acs128_refund.py --schemas hooks -v Core Additional
```

The loader checks both hashes before tests run. The harness validates each generated request and result payload against its base schema, including UUID syntax. It also compares each result's `request_id_ref` with the simulated request ID. All test labels, evidence and retry decisions stay outside the ACS payloads.

## Limits of the example

The Guardian decisions, evidence availability, disclosure policy and transport behavior are scripted. The tests assert the intended outcomes of this local example. They do not validate provider signatures, ACS envelopes, runtime enforcement, a live adapter or the behavior of a retry engine. The retry output states why the example withholds permission. There is no positive retry case. A passing run supplies no ACS conformance claim.

Local review runs used Python 3.12.16 with jsonschema 4.26.0 and Python 3.13.5 with jsonschema 4.19.2. In each environment, the four core tests and two additional tests passed with and without the optional schema check.

## Licensing and attribution

Ise (Shuichi Kumon) prepared this example with AI assistance for discussion. The package follows the [ACS licensing scope at the pinned commit](https://github.com/GenAI-Security-Project/agent-control-standard/blob/76a21fe9956638fc87051895555c2c32c323a760/LICENSING.md).

- The Python test and code examples in this README use the [Apache License 2.0](LICENSE) (`Apache-2.0`).
- The README prose and explanatory tables use [Creative Commons Attribution-ShareAlike 4.0 International](LICENSE-DOCS) (`CC-BY-SA-4.0`).

The external ACS schemas remain in the upstream repository. This independent review draft does not indicate project acceptance.
