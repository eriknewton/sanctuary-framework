//
// ManifestPublisherPairingTests.swift
//
// Real-publisher pairing (Swift half). The fixture
// `Fixtures/manifest-publisher-pairing.json` is NOT hand-built: it is the
// exact `manifest_updated` IPC body produced by the TS manifest publisher, the
// daemon's push builder and its envelope renderer, written by
// `server/scripts/gen-manifest-publisher-pairing-fixture.ts`. The TS half
// (`server/test/castle-wall/runtime/manifest-publisher-pairing-fixture.test.ts`)
// fails when the publisher's signed shape changes and the fixture is stale, so
// a publisher change cannot reach the extension without this suite re-running
// over the new bytes.
//

import XCTest
import CryptoKit
@testable import CastleWallFilter
@testable import CastleWallIPC

final class ManifestPublisherPairingTests: XCTestCase {

    private struct PairingFixture: Decodable {
        let testPublicKeyB64url: String
        let expectedGeneration: Int64
        let expectedCanonicalManifestHex: String
        let ipcEnvelopeBody: String

        enum CodingKeys: String, CodingKey {
            case testPublicKeyB64url = "test_public_key_b64url"
            case expectedGeneration = "expected_generation"
            case expectedCanonicalManifestHex = "expected_canonical_manifest_hex"
            case ipcEnvelopeBody = "ipc_envelope_body"
        }
    }

    private func loadFixture() throws -> PairingFixture {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent("manifest-publisher-pairing.json")
        return try JSONDecoder().decode(PairingFixture.self, from: Data(contentsOf: url))
    }

    /// Decode the envelope body exactly as the IPC client does on-device.
    private func decodeEnvelope(_ text: String) throws -> ManifestUpdatedBody {
        let envelope = try JSONDecoder().decode(MessageEnvelope.self, from: Data(text.utf8))
        guard case .manifestUpdated(let body) = envelope.params else {
            throw NSError(domain: "pairing", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "fixture envelope is not manifest_updated",
            ])
        }
        return body
    }

    func testRealPublisherOutputVerifies() throws {
        let fixture = try loadFixture()
        let body = try decodeEnvelope(fixture.ipcEnvelopeBody)
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)

        let snapshot = try SignedManifestVerifier.verifiedSnapshot(
            from: body,
            pinnedPublicKey: pinned,
            now: Date(timeIntervalSince1970: 0)
        )
        XCTAssertEqual(snapshot.rules.map(\.id).sorted(), [
            "allow-anthropic", "gate-scoped-endpoint", "resolver-dns",
        ])
        XCTAssertEqual(snapshot.agentOrigin?.gateUid, 601)
        XCTAssertEqual(snapshot.operatorBaseline?.essentials.first?.name, "operator-browser")
    }

    func testRealPublisherOutputAppliesThroughDispatcher() throws {
        let fixture = try loadFixture()
        let body = try decodeEnvelope(fixture.ipcEnvelopeBody)
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let engine = FlowEvaluatorEngine()
        let dispatcher = ExtensionDispatcher(
            engine: engine,
            ipcClient: IPCClient(
                options: IPCClientOptions(path: "/tmp/castle-wall-test-no-such-socket.sock"),
                pinnedPublicKey: pinned
            )
        )

        dispatcher.handleInbound(.manifestUpdated(body))

        XCTAssertTrue(engine.manifestStore.hasSnapshot)
        XCTAssertEqual(engine.manifestStore.currentRules().count, 3)
        XCTAssertTrue(dispatcher.bindingState.manifestReceived)
        XCTAssertEqual(engine.manifestStore.currentSnapshot()?.generation, fixture.expectedGeneration)
    }

    func testFixtureCarriesTheSignedGenerationAndCanonicalBytes() throws {
        let fixture = try loadFixture()
        let body = try decodeEnvelope(fixture.ipcEnvelopeBody)
        XCTAssertEqual(body.manifest?.generation, fixture.expectedGeneration)
        let raw = try XCTUnwrap(body.receivedManifest)
        XCTAssertEqual(
            try SignedManifestVerifier.canonicalJSONData(raw).hexString,
            fixture.expectedCanonicalManifestHex
        )
        // The test key below is the generator's seed; confirm it is the pinned one.
        XCTAssertEqual(
            Self.fixtureKey.publicKey.rawRepresentation,
            try Base64URL.decode(fixture.testPublicKeyB64url)
        )
    }

    // MARK: - Negative: signature binds the received bytes

    func testTamperedGenerationIsASignatureMismatch() throws {
        let fixture = try loadFixture()
        let (baseManifest, rules) = try rawParts(fixture)
        var manifest = baseManifest
        manifest["generation"] = fixture.expectedGeneration + 1
        // Keep the fixture's signature: only the generation changed.
        let body = try rewrap(manifest: manifest, rules: rules, keepingSignatureOf: fixture)
        assertRefused(body, fixture: fixture, as: .signatureMismatch)
    }

    func testMissingReceivedManifestIsRefusedNotDowngraded() throws {
        let fixture = try loadFixture()
        let wire = try decodeEnvelope(fixture.ipcEnvelopeBody)
        // Same typed manifest, signature and rules, but no received form.
        let typedOnly = ManifestUpdatedBody(
            manifest: try XCTUnwrap(wire.manifest),
            signature: try XCTUnwrap(wire.signature),
            rules: wire.rules,
            receivedRules: wire.receivedRules
        )
        assertRefused(typedOnly, fixture: fixture, as: .missingReceivedManifest)
    }

    // MARK: - Negative: authentic but unmodelled or out-of-range shapes

    func testUnknownSignedTopLevelFieldIsRefusedByName() throws {
        let fixture = try loadFixture()
        let (baseManifest, rules) = try rawParts(fixture)
        var manifest = baseManifest
        manifest["future_signed_constraint"] = ["enabled": true]
        let body = try makeSignedBodyFromRawManifest(manifest, rawRules: rules, privateKey: Self.fixtureKey)
        assertRefused(body, fixture: fixture, as: .unknownSignedManifestField("future_signed_constraint"))

        // Without a re-signature the same injection is a plain signature failure.
        let unsigned = try rewrap(manifest: manifest, rules: rules, keepingSignatureOf: fixture)
        assertRefused(unsigned, fixture: fixture, as: .signatureMismatch)
    }

    func testOutOfRangeGenerationsAreRefused() throws {
        let fixture = try loadFixture()
        let (base, rules) = try rawParts(fixture)
        let max = SignedManifestVerifier.manifestGenerationMax
        for bad: Any in [0, -1, max + 1, NSNull()] {
            var manifest = base
            manifest["generation"] = bad
            let body = try makeSignedBodyFromRawManifest(manifest, rawRules: rules, privateKey: Self.fixtureKey)
            XCTAssertThrowsError(try verify(body, fixture: fixture), "generation \(bad)") { error in
                guard case SignedManifestVerificationError.invalidManifestGeneration = error else {
                    return XCTFail("generation \(bad): expected invalidManifestGeneration, got \(error)")
                }
            }
        }
        // The boundary itself (2^53 - 1) is a valid generation.
        var boundary = base
        boundary["generation"] = max
        let ok = try makeSignedBodyFromRawManifest(boundary, rawRules: rules, privateKey: Self.fixtureKey)
        XCTAssertEqual(try verify(ok, fixture: fixture).generation, max)
    }

    func testNestedUnmodelledSignedFieldIsATypedMismatch() throws {
        let fixture = try loadFixture()
        let (baseManifest, rules) = try rawParts(fixture)
        var manifest = baseManifest
        var origin = try XCTUnwrap(manifest["agent_origin"] as? [String: Any])
        origin["future_origin_constraint"] = "x"
        manifest["agent_origin"] = origin
        let body = try makeSignedBodyFromRawManifest(manifest, rawRules: rules, privateKey: Self.fixtureKey)
        assertRefused(body, fixture: fixture, as: .signedManifestTypedMismatch)
    }

    // MARK: - Anti-rollback through the real apply path

    func testLowerGenerationAfterHigherIsRefusedAndPriorPolicyKept() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let store = ManifestStore()
        let cache = FlowCache(capacity: 8)
        let current = try decodeEnvelope(fixture.ipcEnvelopeBody)
        XCTAssertNotNil(apply(current, store: store, cache: cache, pinned: pinned))

        let older = try resigned(fixture, generation: fixture.expectedGeneration - 1)
        XCTAssertNil(apply(older, store: store, cache: cache, pinned: pinned))
        XCTAssertEqual(store.currentSnapshot()?.generation, fixture.expectedGeneration)
        XCTAssertThrowsError(try ManifestGenerationGuard.admit(
            candidate: try verify(older, fixture: fixture),
            held: store.currentSnapshot()
        )) { error in
            XCTAssertEqual(
                error as? SignedManifestVerificationError,
                .manifestGenerationRollback(
                    candidate: fixture.expectedGeneration - 1,
                    highWater: fixture.expectedGeneration
                )
            )
        }

        // A newer generation is still admitted afterwards.
        let newer = try resigned(fixture, generation: fixture.expectedGeneration + 1)
        XCTAssertNotNil(apply(newer, store: store, cache: cache, pinned: pinned))
        XCTAssertEqual(store.currentSnapshot()?.generation, fixture.expectedGeneration + 1)
    }

    func testEqualGenerationDifferentBytesIsRefusedButIdenticalRePushIsAccepted() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let store = ManifestStore()
        let cache = FlowCache(capacity: 8)
        let current = try decodeEnvelope(fixture.ipcEnvelopeBody)
        XCTAssertNotNil(apply(current, store: store, cache: cache, pinned: pinned))

        // Identical re-push (the daemon re-sends its snapshot on subscribe).
        XCTAssertNotNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: store, cache: cache, pinned: pinned
        ))

        // Same generation, different signed bytes.
        let refork = try resigned(
            fixture,
            generation: fixture.expectedGeneration,
            issuedAt: "2026-11-20T00:00:01.000Z"
        )
        XCTAssertNil(apply(refork, store: store, cache: cache, pinned: pinned))
        XCTAssertThrowsError(try ManifestGenerationGuard.admit(
            candidate: try verify(refork, fixture: fixture),
            held: store.currentSnapshot()
        )) { error in
            XCTAssertEqual(
                error as? SignedManifestVerificationError,
                .manifestGenerationRefork(generation: fixture.expectedGeneration)
            )
        }
    }

    func testLegacyBodyWithoutGenerationIsRefusedOnceAGenerationIsHeld() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let store = ManifestStore()
        let cache = FlowCache(capacity: 8)

        // Legacy then generation-bearing: admitted (upgrade path).
        let legacy = try resigned(fixture, generation: nil)
        XCTAssertNotNil(apply(legacy, store: store, cache: cache, pinned: pinned))
        XCTAssertNil(store.currentSnapshot()?.generation)
        XCTAssertNotNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: store, cache: cache, pinned: pinned
        ))

        // Generation-bearing then legacy: refused as a rollback.
        XCTAssertNil(apply(legacy, store: store, cache: cache, pinned: pinned))
        XCTAssertEqual(store.currentSnapshot()?.generation, fixture.expectedGeneration)
    }

    func testHighWaterSurvivesRestartThroughThePersistedManifest() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("last-valid-manifest.json")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let first = ManifestStore(lastValidManifestURL: url)
        XCTAssertNotNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: first, cache: FlowCache(capacity: 8), pinned: pinned
        ))

        // Restart: a fresh store recovers the persisted manifest, which
        // re-verifies over the persisted received bytes.
        let restarted = ManifestStore(lastValidManifestURL: url)
        let cache = FlowCache(capacity: 8)
        let recovered = IPCBridgeNotifications.recoverPersistedManifest(
            store: restarted, cache: cache, pinnedPublicKey: pinned
        )
        XCTAssertEqual(recovered?.generation, fixture.expectedGeneration)

        let older = try resigned(fixture, generation: fixture.expectedGeneration - 1)
        XCTAssertNil(apply(older, store: restarted, cache: cache, pinned: pinned))
        XCTAssertEqual(restarted.currentSnapshot()?.generation, fixture.expectedGeneration)
    }

    func testPersistFailureRefusesTheUpdateAndRestartKeepsTheFloor() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let url = dir.appendingPathComponent("last-valid-manifest.json")
        let fm = FileManager.default
        defer {
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? fm.removeItem(at: dir)
        }

        // Generation G is accepted and persisted.
        let store = ManifestStore(lastValidManifestURL: url)
        let cache = FlowCache(capacity: 8)
        XCTAssertNotNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: store, cache: cache, pinned: pinned
        ))
        let persistedBefore = try Data(contentsOf: url)

        // Inject a persist write failure: the directory becomes read-only, so
        // the atomic replace of the last-valid file cannot land.
        try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        XCTAssertThrowsError(try store.persistLastValidManifest(
            try decodeEnvelope(fixture.ipcEnvelopeBody)
        ), "precondition: the injected write failure must actually fail the write")

        // G+1 is refused because it cannot be made durable; G stays live.
        let newer = try resigned(fixture, generation: fixture.expectedGeneration + 1)
        XCTAssertNil(apply(newer, store: store, cache: cache, pinned: pinned))
        XCTAssertEqual(store.currentSnapshot()?.generation, fixture.expectedGeneration)
        XCTAssertEqual(try Data(contentsOf: url), persistedBefore)

        // An identical re-push of the held snapshot still re-binds while the
        // disk is unwritable (it changes no mark).
        XCTAssertNotNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: store, cache: cache, pinned: pinned
        ))

        // Restart: recovery restores G, the generation that was actually live,
        // and an older push stays refused.
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let restarted = ManifestStore(lastValidManifestURL: url)
        let restartedCache = FlowCache(capacity: 8)
        XCTAssertEqual(IPCBridgeNotifications.recoverPersistedManifest(
            store: restarted, cache: restartedCache, pinnedPublicKey: pinned
        )?.generation, fixture.expectedGeneration)
        let older = try resigned(fixture, generation: fixture.expectedGeneration - 1)
        XCTAssertNil(apply(older, store: restarted, cache: restartedCache, pinned: pinned))
        XCTAssertEqual(restarted.currentSnapshot()?.generation, fixture.expectedGeneration)

        // With the disk writable again, G+1 is admitted and becomes the floor.
        XCTAssertNotNil(apply(newer, store: restarted, cache: restartedCache, pinned: pinned))
        XCTAssertEqual(restarted.currentSnapshot()?.generation, fixture.expectedGeneration + 1)
    }

    func testLegacyHeldThenPersistFailureDoesNotOpenAGenerationGap() throws {
        let fixture = try loadFixture()
        let pinned = try Base64URL.decode(fixture.testPublicKeyB64url)
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let url = dir.appendingPathComponent("last-valid-manifest.json")
        let fm = FileManager.default
        defer {
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? fm.removeItem(at: dir)
        }

        // A legacy manifest is held and persisted.
        let store = ManifestStore(lastValidManifestURL: url)
        let cache = FlowCache(capacity: 8)
        XCTAssertNotNil(apply(
            try resigned(fixture, generation: nil),
            store: store, cache: cache, pinned: pinned
        ))

        // The first generation-bearing push cannot be persisted: refused, so
        // the live state never runs ahead of the generation-less file.
        try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        XCTAssertNil(apply(
            try decodeEnvelope(fixture.ipcEnvelopeBody),
            store: store, cache: cache, pinned: pinned
        ))
        XCTAssertNil(store.currentSnapshot()?.generation)
    }

    // MARK: - Helpers

    /// The generator's test-only seed: SHA-256 of a public label. Must match
    /// `seed` in `server/scripts/gen-manifest-publisher-pairing-fixture.ts`.
    private static let fixtureKey: Curve25519.Signing.PrivateKey = {
        let seed = Data(SHA256.hash(data: Data("manifest-publisher-pairing-test-only".utf8)))
        return try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    }()

    private func verify(_ body: ManifestUpdatedBody, fixture: PairingFixture) throws -> ManifestSnapshot {
        try SignedManifestVerifier.verifiedSnapshot(
            from: body,
            pinnedPublicKey: try Base64URL.decode(fixture.testPublicKeyB64url),
            now: Date(timeIntervalSince1970: 0)
        )
    }

    private func assertRefused(
        _ body: ManifestUpdatedBody,
        fixture: PairingFixture,
        as expected: SignedManifestVerificationError,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try verify(body, fixture: fixture), file: file, line: line) { error in
            XCTAssertEqual(error as? SignedManifestVerificationError, expected, file: file, line: line)
        }
    }

    @discardableResult
    private func apply(
        _ body: ManifestUpdatedBody,
        store: ManifestStore,
        cache: FlowCache,
        pinned: Data
    ) -> ManifestSnapshot? {
        IPCBridgeNotifications.applyManifestUpdated(
            message: .manifestUpdated(body),
            store: store,
            cache: cache,
            pinnedPublicKey: pinned,
            now: Date(timeIntervalSince1970: 0)
        )
    }

    /// The fixture's raw manifest object and raw rule array, as JSON objects.
    private func rawParts(_ fixture: PairingFixture) throws -> ([String: Any], [Any]) {
        let envelope = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(fixture.ipcEnvelopeBody.utf8)) as? [String: Any]
        )
        let params = try XCTUnwrap(envelope["params"] as? [String: Any])
        return (
            try XCTUnwrap(params["manifest"] as? [String: Any]),
            try XCTUnwrap(params["rules"] as? [Any])
        )
    }

    /// Re-sign the real publisher manifest with a different generation (or
    /// none) and optionally a different issued-at, keeping every other field.
    private func resigned(
        _ fixture: PairingFixture,
        generation: Int64?,
        issuedAt: String? = nil
    ) throws -> ManifestUpdatedBody {
        let (baseManifest, rules) = try rawParts(fixture)
        var manifest = baseManifest
        manifest["generation"] = generation
        if let issuedAt { manifest["issued_at"] = issuedAt }
        return try makeSignedBodyFromRawManifest(manifest, rawRules: rules, privateKey: Self.fixtureKey)
    }

    /// Wrap a mutated raw manifest with the fixture's ORIGINAL signature.
    private func rewrap(
        manifest: [String: Any],
        rules: [Any],
        keepingSignatureOf fixture: PairingFixture
    ) throws -> ManifestUpdatedBody {
        let envelope = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(fixture.ipcEnvelopeBody.utf8)) as? [String: Any]
        )
        var params = try XCTUnwrap(envelope["params"] as? [String: Any])
        params["manifest"] = manifest
        params["rules"] = rules
        return try JSONDecoder().decode(
            ManifestUpdatedBody.self,
            from: JSONSerialization.data(withJSONObject: params)
        )
    }
}

private extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
