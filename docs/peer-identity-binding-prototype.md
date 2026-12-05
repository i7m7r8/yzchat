# Android peer identity binding persistence prototype

This is a deliberately small, experimental persistence primitive. It is not a peer enrollment flow,
identity verification feature, or protocol security guarantee.

## API and behavior

`PeerIdentityBindingStore.bindExplicitly(conversationId, identityKey)` is the only new write path.
The caller must supply both values explicitly. The store:

- accepts only a byte array of exactly 1,984 bytes (the current encoded Dilithium3 + Ed25519 public-key
  layout); this checks format length only, not cryptographic validity;
- requires the conversation ID to resolve to an existing `conversations` row with `isGroup = false`
  and `groupId IS NULL`;
- writes one BLOB key per conversation ID, using a Room transaction and `INSERT OR IGNORE`;
- returns `BOUND`, `ALREADY_BOUND`, `CONFLICT`, `CONVERSATION_NOT_FOUND`, or
  `NOT_DIRECT_CONVERSATION`; a different key never replaces the stored key.

There is no operation that derives a binding from aliases, `participantKeys`, message senders, a
contact row, or any other existing data. Existing records remain unbound until some future feature
explicitly calls this API with a key. This prototype has no UI or enrollment caller.

The v2 -> v3 migration only creates the new table; it does not rewrite, interpret, or discard
existing conversation or contact data. A restrictive foreign key intentionally prevents deleting or
`INSERT OR REPLACE`-replacing a conversation row while its binding exists, rather than cascading away
the binding. That may cause existing replace-style conversation writes for a bound row to fail and
must be accounted for before production use. A SQLite trigger also rejects changes to participantKeys,
isGroup, or groupId on a bound conversation while allowing metadata changes. The trigger is installed
by the migration for existing databases and by a callback for fresh databases; every future Room
builder must register that callback. This protection still needs device-level and migration tests.

## Security and provenance limitations

- The API has no authenticated key source, user confirmation, out-of-band comparison, signature check,
  or key-exchange integration. A future caller could persist an attacker-supplied key. The fact that
  a row exists must never be treated as proof of identity, verification, trust, or successful
  authentication.
- A matching length does not validate that the bytes form a valid Dilithium3/Ed25519 key pair or
  that the peer controls the corresponding private key.
- No verified flag or trust claim is stored or emitted. The transport/protocol does not enforce this
  binding and may continue accepting messages independently of it.
- The binding is local Room data only. Ordinary database modification, backup restore, rollback,
  device compromise, or app data clearing can alter or erase it. There is no hardware-backed integrity,
  anti-rollback, synchronization, or transparency mechanism.
- The current stable anchor is the existing `conversations.id` primary key. Conversation lifecycle
  and ID reuse semantics need review before a production enrollment flow is introduced.

Treat this only as a fail-closed storage building block. Do not surface it as a verified-contact
indicator or infer a key to enroll from legacy data.
