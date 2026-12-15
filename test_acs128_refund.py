# SPDX-License-Identifier: Apache-2.0
"""Synthetic refund example for ACS Discussion #128. Python 3.10+.

    python test_acs128_refund.py -v                 # Core A through D
    python test_acs128_refund.py -v Additional      # Optional E and F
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


class PostedRecord(NamedTuple):
    operation: str  # Already authenticated by assumption, outside the ACS exchange.


class Event(NamedTuple):
    method: str
    payload: dict
    decision: str | None
    request_id: str


def assess(record=None, *, non_dispatch_proven=False):
    """Return the observer's findings and the local retry policy for this example."""
    if record and record.operation == REFUND:
        return "confirmed", "dispatched", "not permitted (effect confirmed)"
    if non_dispatch_proven:
        return "unconfirmed", "not dispatched", "held (needs separate permission)"
    return "unconfirmed", "unknown", "held (unresolved)"


class Host:
    def __init__(self):
        self.trace, self.posted, self.model, self.notices = [], [], [], []

    def hook(self, method, payload, decision):
        if VALIDATORS:
            VALIDATORS[method].validate(payload)
        event = Event(method, payload, decision, str(UUID(int=len(self.trace) + 1)))
        self.trace.append(event)
        return event

    def refund(self, result_decision, *, request_decision="ALLOW", transport_ok=True):
        tool = {"name": "refund"}
        request = {"tool": tool, "arguments": {"refund_id": {"value": REFUND}}}
        call = self.hook(REQUEST, request, request_decision)
        if call.decision != "ALLOW":
            return
        self.posted.append(REFUND)  # Private provider state, unavailable to assess().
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
    def exercise(self, decision, record, *, transport_ok=True, status="ALLOW"):
        host = Host()
        host.refund(decision, transport_ok=transport_ok)
        self.assertEqual([e.method for e in host.trace], [REQUEST, RESULT])
        call, gate = host.trace
        self.assertEqual(call.decision, "ALLOW")
        self.assertEqual(gate.decision, decision)
        self.assertEqual(gate.payload["request_id_ref"], call.request_id)
        self.assertEqual(host.posted, [REFUND])
        self.assertEqual(host.notices, [])
        observation = assess(record)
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
        self.assertEqual(assess(), ("unconfirmed", "unknown", "held (unresolved)"))
        self.assertEqual(assess(non_dispatch_proven=True),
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
