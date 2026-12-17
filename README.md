# Zero-Config Mesh Overlay & NAT Traversal Tunnel

User-space overlay that connects developer machines and local services across home routers,
CGNAT and strict firewalls — no port forwarding, no static VPN config, no SaaS tunnel.

Built one milestone at a time on **Java 25 (LTS)** with the JDK only plus JUnit 5 for tests.

## Modules

| Module             | Role                                                                                   |
|--------------------|----------------------------------------------------------------------------------------|
| `mesh-proto`       | Wire frame codec, crypto primitives, replay window, deterministic NAT simulation (tests) |
| `mesh-coordinator` | Authenticates peers by public key, tracks services and reflexive endpoints, detects NAT mapping, coordinates hole punching, signs relay tokens |
| `mesh-relay`       | Opaque relay for encrypted UDP frames when hole punching fails; token, idle and rate enforcement |
| `mesh-node`        | Peer daemon and CLI: identity, trust allowlist, hole punching, relay fallback and upgrade, `expose` / `bind` |

## Milestone tracker

| Milestone | Scope                                                                  | Status |
|-----------|------------------------------------------------------------------------|--------|
| M0        | Repo skeleton; `mesh-proto` framing, mux flag vocabulary, replay window | ✅ done, 48 tests |
| M1        | Crypto: X25519, HKDF (JDK `KDF`), ChaCha20-Poly1305, AAD, handshake, rekey | next   |
| M2        | Stream multiplexing and credit-based flow control                       | planned |
| M3        | Deterministic NAT simulator and STUN-like probe frames                  | planned |
| M4        | `mesh-coordinator`                                                      | planned |
| M5        | `mesh-relay`                                                            | planned |
| M6        | `mesh-node` daemon and CLI                                              | planned |
| M7        | Cross-module integration tests, threat model                            | planned |

## Build

Requirements: JDK 25 and Maven 3.9+.

```
mvn test          # compile and run every module's tests
mvn -q -pl mesh-proto test   # single module
```

## Verified Java 25 notes

- `javax.crypto.KDF` with `"HKDF-SHA256"` and `HKDFParameterSpec` is final in JDK 25 and
  produces RFC 5869 Test Case 1 output exactly.
- `ChaCha20-Poly1305`, `X25519` key agreement and `HmacSHA256` are provided by SunJCE/SunEC.
- `StructuredTaskScope` is **still a preview API in JDK 25** (requires `--enable-preview` at
  compile and run time). It is therefore not used in the main code; concurrency is built on
  virtual threads with `Executors.newVirtualThreadPerTaskExecutor()` and explicit cancellation.

## Documentation

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — wire format, headers, AAD, replay window.
