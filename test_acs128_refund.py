# SPDX-License-Identifier: Apache-2.0
"""Synthetic refund example for ACS Discussion #128. Python 3.10+.

    python test_acs128_refund.py -v                 # Core A through D
    python test_acs128_refund.py -v Additional      # Optional E and F
    python test_acs128_refund.py -v Core Additional Binding Recovery  # All cases
    python test_acs128_refund.py -v --schemas path/to/specification/v0.1.0/hooks

ACS source: https://github.com/GenAI-Security-Project/agent-control-standard
Commit: 76a21fe9956638fc87051895555c2c32c323a760
Schemas: specification/v0.1.0/hooks/tool-call-{request,result}.json

Hook decisions are scripted. The authorized observer receives a synthetic
provider record whose authenticity is assumed. No ACS runtime is exercised.
All labels and policy decisions below are local to this example.
"""

import argparse
import hashlib
import json
import unittest
from pathlib import Path
from typing import NamedTuple
from uuid import UUID

REQUEST, RESULT = "steps/toolCallRequest", "steps/toolCallResult"
REFUND = "refund-17"
NOTICE = "Your support request has been received."
VALIDATORS = {}
PINS = {
    REQUEST: ("tool-call-request.json",
              "fe166b2b070be94fe2fe88a96db7dc1583b65b7c328a8b15b620a065af6b7691"),
    RESULT: ("tool-call-result.json",
             "8f9e68825e224c187bed87f4b9e0463a50f374757e801542868f5f6512c5ca2e"),
}


PROVIDER = "payments-a"
HELD = ("unconfirmed", "unknown", "held (unresolved)")
CONFIRMED = ("confirmed", "dispatched", "not permitted (effect confirmed)")


def refund_request(operation=REFUND, amount=1000, beneficiary="customer-7"):
    arguments = {"amount_cents": {"value": amount}, "beneficiary": {"value": beneficiary}}
    if operation is not None:
        arguments["refund_id"] = {"value": operation}
    return {"tool": {"name": "refund"}, "arguments": arguments}


def digest(request):
    raw = json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class Approval(NamedTuple):
    # Trusted, pre-verified approval for this occurrence, outside the hook.
    provider: str
    nonce: str
    action_digest: str


class PostedRecord(NamedTuple):
    operation: str | None
    provider: str = PROVIDER
    action_digest: str | None = None
    nonce: str | None = None


def matches(request, provider, record, approval):
    if not provider or provider != record.provider:
        return False
    operation = request["arguments"].get("refund_id", {}).get("value")
    if record.operation != operation:
        return False
    if record.action_digest is not None and record.action_digest != digest(request):
        return False
    if approval is not None or record.nonce is not None:
        return bool(approval and approval.nonce and approval.provider == provider
                    and record.nonce == approval.nonce
                    and record.action_digest == approval.action_digest == digest(request))
    return bool(operation)


class ApprovalUses:
    """Single-process simulation of a provider's one-use dispatch gate."""
    def __init__(self):
        self.used = set()

    def consume(self, provider, request, approval):
        key = (provider, approval.nonce)
        if (not provider or not approval.nonce or approval.provider != provider
                or approval.action_digest != digest(request) or key in self.used):
            return False
        self.used.add(key)
        return True


class Event(NamedTuple):
    method: str
    payload: dict
    decision: str | None
    request_id: str


def assess(request, provider, record=None, *, approval=None, non_dispatch_proven=False):
    """Return the observer's findings and the local retry policy for this example."""
    if record and matches(request, provider, record, approval):
        return CONFIRMED
    if non_dispatch_proven:
        return "unconfirmed", "not dispatched", "held (needs separate permission)"
    return HELD


class Host:
    def __init__(self):
        self.trace, self.posted, self.model, self.notices = [], [], [], []

    def hook(self, method, payload, decision):
        if VALIDATORS:
            VALIDATORS[method].validate(payload)
        event = Event(method, payload, decision, str(UUID(int=len(self.trace) + 1)))
        self.trace.append(event)
        return event

    def refund(self, result_decision, *, request_decision="ALLOW", transport_ok=True,
               operation=REFUND):
        tool = {"name": "refund"}
        request = refund_request(operation)
        call = self.hook(REQUEST, request, request_decision)
        if call.decision != "ALLOW":
            return
        self.posted.append(operation)  # Private provider state, unavailable to assess().
        result = {"tool": tool, "request_id_ref": call.request_id,
                  "exit_status": "success", "outputs": [{"value": "posted"}]}
        gate = self.hook(RESULT, result, result_decision)
        if gate.decision == "ALLOW" and transport_ok:
            self.model.append(result["outputs"][0]["value"])

    def send_status(self, decision):
        # Separately requested. Only this generic case notice may be disclosed.
        payload = {"tool": {"name": "send_case_update"},
                   "arguments": {"message": {"value": NOTICE}}}
        if self.hook(REQUEST, payload, decision).decision == "ALLOW":
            self.notices.append(NOTICE)


class Scenario(unittest.TestCase):
    def exercise(self, decision, record, *, transport_ok=True, status="ALLOW", operation=REFUND):
        host = Host()
        host.refund(decision, transport_ok=transport_ok, operation=operation)
        self.assertEqual([e.method for e in host.trace], [REQUEST, RESULT])
        call, gate = host.trace
        self.assertEqual(call.decision, "ALLOW")
        self.assertEqual(gate.decision, decision)
        self.assertEqual(gate.payload["request_id_ref"], call.request_id)
        self.assertEqual(host.posted, [operation])
        self.assertEqual(host.notices, [])
        observation = assess(call.payload, PROVIDER, record)
        host.send_status(status)
        self.assertEqual([e.method for e in host.trace], [REQUEST, RESULT, REQUEST])
        self.assertEqual(host.trace[-1].payload["tool"]["name"], "send_case_update")
        self.assertEqual(host.trace[-1].decision, status)
        self.assertEqual(host.notices, [NOTICE] if status == "ALLOW" else [])
        return host, observation


class Core(Scenario):
    def test_A_delivered(self):
        host, observed = self.exercise("ALLOW", PostedRecord(REFUND))
        self.assertEqual(host.model, ["posted"])
        self.assertEqual(observed, ("confirmed", "dispatched", "not permitted (effect confirmed)"))

    def test_B_denied(self):
        host, observed = self.exercise("DENY", PostedRecord(REFUND))
        self.assertEqual(host.model, [])
        self.assertEqual(observed, ("confirmed", "dispatched", "not permitted (effect confirmed)"))

    def test_C_same_hooks_different_provider_record(self):
        b, known = self.exercise("DENY", PostedRecord(REFUND))
        c, unknown = self.exercise("DENY", PostedRecord("refund-18"))
        self.assertEqual(b.trace, c.trace)
        self.assertEqual(c.model, [])
        self.assertEqual(known, ("confirmed", "dispatched", "not permitted (effect confirmed)"))
        self.assertEqual(unknown, ("unconfirmed", "unknown", "held (unresolved)"))

    def test_D_timeout_two_evidence_conditions(self):
        host = Host()
        # None means no decision arrived. This simulated host stops before dispatch.
        host.refund(None, request_decision=None)
        self.assertEqual([(e.method, e.decision) for e in host.trace], [(REQUEST, None)])
        self.assertEqual(host.posted, [])
        self.assertEqual(host.model, [])
        # The observer cannot read host.posted. Only the second view has proof.
        self.assertEqual(assess(host.trace[0].payload, PROVIDER), ("unconfirmed", "unknown", "held (unresolved)"))
        self.assertEqual(assess(host.trace[0].payload, PROVIDER, non_dispatch_proven=True),
                         ("unconfirmed", "not dispatched", "held (needs separate permission)"))


class Additional(Scenario):
    def test_E_delivery_allowed_but_lost(self):
        host, observed = self.exercise("ALLOW", PostedRecord(REFUND), transport_ok=False)
        self.assertEqual(host.model, [])
        self.assertEqual(observed, ("confirmed", "dispatched", "not permitted (effect confirmed)"))

    def test_F_separate_status_denied(self):
        host, observed = self.exercise("DENY", PostedRecord(REFUND), status="DENY")
        self.assertEqual(host.model, [])
        self.assertEqual(host.notices, [])
        self.assertEqual(observed, ("confirmed", "dispatched", "not permitted (effect confirmed)"))


class Binding(Scenario):
    def test_G_operation_from_actual_request(self):
        for op, expected in [("refund-18", CONFIRMED), (REFUND, HELD)]:
            with self.subTest(record=op):
                _, result = self.exercise("DENY", PostedRecord(op), operation="refund-18")
                self.assertEqual(result, expected)

    def test_H_provider_namespace(self):
        request = refund_request()
        other = PostedRecord(REFUND, "payments-b", digest(request))
        self.assertEqual(assess(request, PROVIDER, other), HELD)
        self.assertEqual(assess(request, "payments-b", other), CONFIRMED)

    def test_I_content_binding(self):
        request = refund_request()
        for other in (refund_request(amount=1001), refund_request(beneficiary="customer-8")):
            record = PostedRecord(REFUND, PROVIDER, digest(other))
            self.assertEqual(assess(request, PROVIDER, record), HELD)
            self.assertEqual(assess(other, PROVIDER, record), CONFIRMED)

    def test_J_digest_only_cannot_select_an_occurrence(self):
        host = Host()
        for _ in range(2):
            host.refund("DENY", operation=None)
        a, b = host.trace[::2]
        self.assertNotEqual(a.request_id, b.request_id)
        self.assertEqual(a.payload, b.payload)
        self.assertNotIn("refund_id", a.payload["arguments"])
        only_record = PostedRecord(None, PROVIDER, digest(a.payload))
        for call in (a, b):
            self.assertEqual(assess(call.payload, PROVIDER, only_record), HELD)
        # Even a local operation ID cannot substitute for a missing provider echo.
        req = refund_request()
        self.assertEqual(assess(req, PROVIDER, PostedRecord(None, PROVIDER, digest(req))), HELD)

    def test_K_nonce_selects_one_approval(self):
        request = refund_request(None)
        first = Approval(PROVIDER, "n1", digest(request))
        second = first._replace(nonce="n2")
        proof = PostedRecord(None, PROVIDER, digest(request), "n1")
        self.assertEqual(assess(request, PROVIDER, proof, approval=first), CONFIRMED)
        self.assertEqual(assess(request, PROVIDER, proof, approval=second), HELD)
        for bad in (proof._replace(nonce=None), proof._replace(action_digest=None),
                    proof._replace(action_digest=digest(refund_request(None, amount=1))),
                    proof._replace(provider="payments-b")):
            self.assertEqual(assess(request, PROVIDER, bad, approval=first), HELD)
        self.assertEqual(assess(request, PROVIDER, proof), HELD)
        for wrong in (first._replace(provider="payments-b"), first._replace(nonce=""),
                      first._replace(action_digest=digest(refund_request()))):
            self.assertEqual(assess(request, PROVIDER, proof, approval=wrong), HELD)
        # Even a matching nonce cannot override a missing or conflicting operation ID.
        identified = refund_request()
        approval = first._replace(action_digest=digest(identified))
        for op in (None, "refund-18"):
            evidence = PostedRecord(op, PROVIDER, digest(identified), "n1")
            self.assertEqual(assess(identified, PROVIDER, evidence, approval=approval), HELD)

    def test_L_approval_reuse(self):
        request = refund_request(None)
        approval = Approval(PROVIDER, "n1", digest(request))
        uses = ApprovalUses()
        self.assertFalse(uses.consume("payments-b", request, approval))
        self.assertFalse(uses.consume(PROVIDER, refund_request(None, amount=1), approval))
        self.assertTrue(uses.consume(PROVIDER, request, approval))
        self.assertFalse(uses.consume(PROVIDER, request, approval))
        self.assertTrue(uses.consume(PROVIDER, request, approval._replace(nonce="n2")))


class Dispatch(NamedTuple):
    attempt_id: str
    nonce: str
    action_digest: str


class Ledger(NamedTuple):
    # Authenticated provider evidence for a closed observation window.
    binding: PostedRecord
    effect_ids: tuple[str, ...]
    complete: bool = False


class Observation(NamedTuple):
    attempts: int
    conflict: bool
    exact_effects: int | None
    retry: str


def observe(request, provider, approval, trace, ledger=None):
    """Trace is scoped to the expected provider. Count only distinct sends."""
    sends = [s for s in trace if s.nonce == approval.nonce]
    attempts = len({s.attempt_id for s in sends})
    hashes = {s.action_digest for s in sends}
    if len(hashes) > 1:
        return Observation(attempts, True, None, "held (dispatch conflict)")
    unknown = Observation(attempts, False, None, HELD[2])
    if (not sends or hashes != {approval.action_digest} or ledger is None
            or not matches(request, provider, ledger.binding, approval)
            or not all(ledger.effect_ids)):
        return unknown
    if ledger.effect_ids:
        count = len(set(ledger.effect_ids)) if ledger.complete else None
        return Observation(attempts, False, count, CONFIRMED[2])
    if ledger.complete:
        return Observation(attempts, False, 0, "held (needs separate permission)")
    return unknown


class Recovery(unittest.TestCase):
    def setUp(self):
        self.request = refund_request(None)
        h = digest(self.request)
        self.approval = Approval(PROVIDER, "n1", h)
        self.assertTrue(ApprovalUses().consume(PROVIDER, self.request, self.approval))
        # Scripted history. The response to s1 was lost before the resend.
        self.trace = (Dispatch("s1", "n1", h), Dispatch("s2", "n1", h))
        self.record = PostedRecord(None, PROVIDER, h, "n1")

    def view(self, ledger=None, trace=None):
        return observe(self.request, PROVIDER, self.approval,
                       self.trace if trace is None else trace, ledger)

    def test_M_lost_response_and_resend(self):
        self.assertEqual(self.view(), Observation(2, False, None, HELD[2]))
        self.assertEqual(self.view(trace=self.trace * 2), self.view())

    def test_N_provider_id_without_request_mapping(self):
        ledger = Ledger(self.record._replace(nonce=None), ("tx-8",))
        self.assertEqual(self.view(ledger), Observation(2, False, None, HELD[2]))
        mapped = ledger._replace(binding=self.record)
        self.assertEqual(self.view(mapped), Observation(2, False, None, CONFIRMED[2]))

    def test_O_dispatch_conflict(self):
        first, second = self.trace
        changed = second._replace(action_digest=digest(refund_request(None, amount=1)))
        self.assertEqual(self.view(trace=(first, changed)),
                         Observation(2, True, None, "held (dispatch conflict)"))
        unrelated = changed._replace(nonce="n2")
        self.assertFalse(self.view(trace=(first, unrelated)).conflict)

    def test_P_exact_count_requires_complete_evidence(self):
        ledger = Ledger(self.record, ("tx-8",), complete=True)
        self.assertEqual(self.view(ledger), Observation(2, False, 1, CONFIRMED[2]))
        self.assertIsNone(self.view(ledger._replace(complete=False)).exact_effects)
        for ids, count in [(("tx-8", "tx-8"), 1), (("tx-8", "tx-9"), 2), ((), 0)]:
            with self.subTest(ids=ids):
                result = self.view(ledger._replace(effect_ids=ids))
                self.assertEqual(result.exact_effects, count)
                self.assertEqual(result.retry, CONFIRMED[2] if count else
                                 "held (needs separate permission)")
        for change in [dict(provider="payments-b"), dict(nonce="n2"),
                       dict(nonce=None), dict(action_digest="wrong")]:
            with self.subTest(change=change):
                invalid = ledger._replace(binding=self.record._replace(**change))
                self.assertEqual(self.view(invalid), self.view())


def load_schemas(directory):
    from jsonschema import Draft202012Validator, FormatChecker

    for method, (name, digest) in PINS.items():
        raw = (directory / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"{name} differs from the pinned bytes (check version and LF endings)")
        schema = json.loads(raw)
        Draft202012Validator.check_schema(schema)
        VALIDATORS[method] = Draft202012Validator(schema, format_checker=FormatChecker())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--schemas", type=Path)
    args, rest = parser.parse_known_args()
    if args.schemas:
        load_schemas(args.schemas)
    unittest.main(argv=[__file__, *rest], defaultTest="Core")
