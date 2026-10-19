# SENTINEL Cryptographic Message Schema Specification

**Schema Version:** `1.0.0`

## 1. Protocol Envelope Format

All messages transmitted across the SENTINEL control channel are serialized as JSON and enveloped with cryptographic metadata to guarantee confidentiality, integrity, authenticity, and non-repudiation.

### Envelope Structure

```json
{
  "version": "1.0",
  "sender_id": "ids-interception-01",
  "recipient_id": "response-engine-01",
  "key_id": "ecdh-session-k93fa",
  "nonce": "e3b0c44298fc1c149afbf4c8996fb924",
  "timestamp": 1792398500.123,
  "ciphertext": "a98dfb01c...base64...",
  "tag": "4f9a12c...base64...",
  "signature": "3045022100...base64..."
}
```

- `version`: String semantic version (`"1.0"`).
- `sender_id`: Canonical X.509 Common Name or service identifier of the sending subsystem.
- `recipient_id`: Canonical identifier of the targeted subsystem.
- `key_id`: Identifier for the active negotiated AES-256-GCM symmetric session key.
- `nonce`: 32-character hexadecimal random nonce unique to this message instance.
- `timestamp`: UTC Unix epoch floating-point timestamp. Messages older than 30 seconds are rejected by the freshness validator.
- `ciphertext`: Base64-encoded AES-256-GCM encrypted payload.
- `tag`: Base64-encoded 128-bit GCM authentication tag.
- `signature`: Base64-encoded ECDSA P-256 signature calculated over `sender_id + recipient_id + nonce + timestamp + ciphertext`.

---

## 2. Decrypted Control Message Types

Once decrypted and authenticated, the inner payload represents one of the following concrete message types:

### 2.1 `Verdict` (IDS → Response Engine)
Emitted by the IDS Engine upon identifying an attacker session warranting defensive action.

| Field | Type | Description |
| :--- | :--- | :--- |
| `message_type` | `string` | Must be `"VERDICT"`. |
| `session_id` | `string` | Honeynet session identifier tracking the connection. |
| `src_ip` | `string` | IPv4 address of the suspicious/hostile client. |
| `stage` | `string` | Enum: `RECONNAISSANCE`, `PROBING`, `EXPLOITATION`, `EXFILTRATION`. |
| `sophistication` | `integer` | Metric from `1` (script-kiddie/automated crawler) to `5` (stealthy/custom evasion). |
| `confidence` | `float` | ML scoring certainty in range `[0.0, 1.0]`. |
| `evidence` | `array[string]` | List of Snort SIDs, triggered rules, or anomaly indicators. |
| `timestamp` | `float` | Timestamp of event generation. |
| `nonce` | `string` | Unique random salt for replay deterrence. |

### 2.2 `Action` (Response Engine → Firewall Driver)
Instructs the network packet filter to execute automated containment.

| Field | Type | Description |
| :--- | :--- | :--- |
| `message_type` | `string` | Must be `"ACTION"`. |
| `action_type` | `string` | Enum: `BLOCK`, `THROTTLE`, `ISOLATE`, `REDIRECT`. |
| `target` | `string` | Target IPv4 address or CIDR subnet. |
| `ttl` | `integer` | Rule lifespan in seconds (`0` indicates permanent until revoked). |
| `reason` | `string` | Justification linked to the triggering verdict. |
| `timestamp` | `float` | Action issuance timestamp. |
| `nonce` | `string` | Unique nonce. |

### 2.3 `MutateCmd` (Response Engine → Honeynet)
Instructs the decoy to randomize its attack surfaces to disorient repeat attackers.

| Field | Type | Description |
| :--- | :--- | :--- |
| `message_type` | `string` | Must be `"MUTATE_CMD"`. |
| `seed` | `integer` | Deterministic pseudo-random seed for state reproduction. |
| `surfaces` | `array[string]` | Surfaces to mutate: `ROUTES`, `PARAM_NAMES`, `FAKE_CREDS`, `FILE_PATHS`, `BANNERS`. |
| `timestamp` | `float` | Command timestamp. |
| `nonce` | `string` | Unique nonce. |

### 2.4 `Ack` (Subsystem Response)
Receipt and execution confirmation sent back to the initiator.

| Field | Type | Description |
| :--- | :--- | :--- |
| `message_type` | `string` | Must be `"ACK"`. |
| `ref_nonce` | `string` | Nonce of the command being acknowledged. |
| `status` | `string` | Enum: `SUCCESS`, `FAILURE`, `REJECTED`. |
| `details` | `string` | Execution result or diagnostic error message. |
| `timestamp` | `float` | Acknowledgment timestamp. |
| `nonce` | `string` | Unique nonce for the ACK. |
