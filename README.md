# Credential Handover — SWITCH MCP Bridge prototype

A small **contract/validator** for explicit session-scoped bearer credential handover. This is **not** a credential extractor, OAuth refresher, Windows IPC implementation, or complete SWITCH integration.

## Protocol

A trusted SWITCH controller creates a session-scoped credential, then sends one UTF-8 JSON envelope over a **protected, authenticated local IPC channel** to the bridge. The receiver validates the envelope and uses the bearer only with the declared loopback `/mcp` endpoint. Example with a deliberately fake token:

```json
{"version":1,"session_id":"session_1234","endpoint":"http://127.0.0.1:16800/mcp","bearer":"0000000000000000000000000000000000000000000000000000000000000000","expires_at":1700000300}
```

`expires_at` is a Unix timestamp; maximum lifetime is 3600 seconds. For production use, recommend 60–300 seconds and reissue on restart/rotation. Tokens never belong in CLI arguments, environment variables, source control, diagnostic traces, or Bug Sim events. A Python string cannot be securely zeroized; use short lifetimes and process isolation.

## Run tests

```powershell
python -m unittest discover -s tests -v
```

## Required before real deployment

1. **Windows named pipe** with owner/SID validation and a restrictive DACL, or a child process with safely inherited anonymous pipe handles. Authenticate the sender; a localhost TCP socket alone is insufficient.
2. Bind the handover to the exact controller identity, session ID and destination; verify the bridge is the intended child process.
3. Define one-use acceptance, replay protection, expiration, revocation and atomic rotation. Do not assume an MCP bearer token has an expiry field: this is the bridge's handover lease.
4. The current SWITCH MCP token is created inside the SWITCH session runtime. A third party cannot reliably retrieve it without a supported handover hook from SWITCH maintainers.
5. Build a separate scoped notification credential/API if reporting to Buddy when MCP is down. Never use the MCP bearer for unrelated endpoints.
6. Handle OAuth via official login flow only. Never scrape or copy `~/.codex/auth.json`.
7. Add tests on Windows and fault injection for broken pipes, token rotation, process restarts, and leaked logs.

The validator restricts URLs to explicit loopback HTTP hosts. It does not verify the peer process or guarantee that a loopback service is trusted; that belongs to the transport and controller integration.

