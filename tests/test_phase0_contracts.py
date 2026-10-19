"""Phase 0 Verification Gate: Schema and Stub Services Testing."""
import json
from pathlib import Path
import pytest
import jsonschema

from schema.models import (
    Verdict,
    Action,
    MutateCmd,
    Ack,
    EncryptedEnvelope,
    parse_payload,
    AttackStage,
    ActionType,
    SurfaceType,
    AckStatus,
)
from tests.stubs.stub_node import StubSocketNode


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "protocol.json"


@pytest.fixture(scope="module")
def protocol_schema():
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def test_verdict_schema_validation(protocol_schema):
    """Verify that a valid Verdict conforms to both Pydantic and JSON Schema draft 2020-12."""
    v = Verdict(
        session_id="sess-test-001",
        src_ip="192.168.1.50",
        stage=AttackStage.EXPLOITATION,
        sophistication=4,
        confidence=0.95,
        evidence=["SQLI_UNION_SELECT", "HIGH_ENTROPY"]
    )
    v_dict = json.loads(v.model_dump_json())

    # Validate against JSON schema definition
    verdict_schema = protocol_schema["definitions"]["Verdict"]
    jsonschema.validate(instance=v_dict, schema=verdict_schema)
    assert v_dict["message_type"] == "VERDICT"
    assert v_dict["sophistication"] == 4


def test_invalid_verdict_rejection():
    """Verify that malformed IP and invalid confidence values are rejected."""
    with pytest.raises(ValueError):
        Verdict(
            session_id="s1",
            src_ip="999.999.999.999",  # Invalid IPv4
            stage=AttackStage.RECONNAISSANCE,
            sophistication=3,
            confidence=0.5
        )

    with pytest.raises(ValueError):
        Verdict(
            session_id="s1",
            src_ip="10.0.0.1",
            stage=AttackStage.RECONNAISSANCE,
            sophistication=6,  # Exceeds max 5
            confidence=0.5
        )


def test_action_and_mutate_schema(protocol_schema):
    """Verify Action and MutateCmd serialization and JSON schema adherence."""
    action = Action(
        action_type=ActionType.BLOCK,
        target="192.168.1.50",
        ttl=1800,
        reason="Repeated SQLi detected in session s1"
    )
    act_dict = json.loads(action.model_dump_json())
    jsonschema.validate(instance=act_dict, schema=protocol_schema["definitions"]["Action"])

    mutate = MutateCmd(
        seed=1337,
        surfaces=[SurfaceType.ROUTES, SurfaceType.PARAM_NAMES]
    )
    mut_dict = json.loads(mutate.model_dump_json())
    jsonschema.validate(instance=mut_dict, schema=protocol_schema["definitions"]["MutateCmd"])


def test_stub_socket_end_to_end_exchange():
    """Test stub services exchanging dummy messages end to end over plain sockets."""
    # Spin up stub response engine node
    response_node = StubSocketNode(host="127.0.0.1", port=0)

    def handle_verdict(payload: dict) -> dict:
        v = parse_payload(payload)
        assert isinstance(v, Verdict)
        # Produce corresponding Action
        action = Action(
            action_type=ActionType.BLOCK,
            target=v.src_ip,
            ttl=3600,
            reason=f"Auto-mitigating stage {v.stage}"
        )
        return json.loads(action.model_dump_json())

    response_node.start(handler=handle_verdict)

    try:
        # Simulate IDS sending verdict to Response Engine
        test_verdict = Verdict(
            session_id="sess-ids-009",
            src_ip="172.28.1.105",
            stage=AttackStage.EXPLOITATION,
            sophistication=3,
            confidence=0.91,
            evidence=["PATH_TRAVERSAL_RFI"]
        )

        reply = StubSocketNode.send_message(
            host="127.0.0.1",
            port=response_node.port,
            message_dict=json.loads(test_verdict.model_dump_json())
        )

        resp_action = parse_payload(reply)
        assert isinstance(resp_action, Action)
        assert resp_action.action_type == ActionType.BLOCK
        assert resp_action.target == "172.28.1.105"
        assert len(response_node.received_messages) == 1
    finally:
        response_node.stop()
