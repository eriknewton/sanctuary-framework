//
// DiagnosticClassTests.swift
//
// The public diagnostic classes on ExtensionDispatcher must return closed-set
// tokens only: no associated detail, path, received bytes or rule id may pass
// through, because these are the only values the extension logs with
// `privacy: .public`.
//

import XCTest
@testable import CastleWallFilter
import CastleWallIPC

final class DiagnosticClassTests: XCTestCase {
    private let planted = "/Users/someone/Library/secret-path agent=hermes rule=allow-telegram"

    func testSigningErrorClassesAreClosedTokens() {
        let cases: [(AuditProducerSigningError, String)] = [
            (.unsupportedOutcome, "unsupported-outcome"),
            (.canonicalizationFailed(planted), "canonicalization-failed"),
            (.signerUnavailable("audit-producer sign reply did not arrive within 5.0s (helper unreachable or XPC reply dropped)"), "signer-unavailable/chain-watchdog-timeout"),
            (.signerUnavailable("audit producer sign call timed out; connection reclaimed"), "signer-unavailable/xpc-deadline"),
            (.signerUnavailable("audit producer helper unreachable: \(planted)"), "signer-unavailable/helper-unreachable"),
            (.signerUnavailable("audit producer helper proxy unavailable"), "signer-unavailable/proxy-unavailable"),
            (.signerUnavailable("empty payload"), "signer-unavailable/helper-empty-payload"),
            (.signerUnavailable("sign failed"), "signer-unavailable/helper-sign-failed"),
            (.signerUnavailable(planted), "signer-unavailable/other"),
            (.emptySignature, "empty-signature"),
            (.statePersistenceFailed("audit producer chain state could not be loaded: \(planted)"), "state-persistence-failed/load"),
            (.statePersistenceFailed("audit producer chain state could not be saved: \(planted)"), "state-persistence-failed/save"),
            (.statePersistenceFailed("audit producer chain state conflicts with in-memory cursor at next_seq 7"), "state-persistence-failed/conflict"),
            (.statePersistenceFailed(planted), "state-persistence-failed/other"),
            (.chainAdvancedBeforeSignReply, "chain-advanced-before-sign-reply"),
            (.signingQueueFull(maxQueued: 64, droppedCount: 12), "signing-queue-full"),
        ]
        for (error, expected) in cases {
            XCTAssertEqual(ExtensionDispatcher.signingErrorClass(error), expected)
        }
    }

    func testSendFailureClassKeepsOnlyTheErrnoNumber() {
        XCTAssertEqual(ExtensionDispatcher.sendFailureClass("send() errno=35"), "send-errno-35")
        XCTAssertEqual(ExtensionDispatcher.sendFailureClass("send() errno=\(planted)"), "send-errno")
        XCTAssertEqual(ExtensionDispatcher.sendFailureClass("short write: 10 of 20 bytes"), "short-write")
        XCTAssertEqual(ExtensionDispatcher.sendFailureClass("envelope body is not valid utf-8"), "envelope-not-utf8")
        XCTAssertEqual(ExtensionDispatcher.sendFailureClass(planted), "other")
    }

    func testPublishedReconnectReasonsRenderFromClosedSetsOnly() {
        typealias Reason = ExtensionDispatcher.ReconnectReason
        XCTAssertEqual(Reason.lazyRebind(verdictWhile: .deadChannel).label, "lazy-rebind (verdict-while-deadChannel)")
        XCTAssertEqual(Reason.lazyRebind(verdictWhile: .retrying).label, "lazy-rebind (verdict-while-retrying)")
        XCTAssertEqual(Reason.startFailure(.initial).label, "start failure (initial)")
        XCTAssertEqual(Reason.startFailure(.retry).label, "start failure (retry)")
        XCTAssertEqual(Reason.transportDropped.label, "transport dropped")
        XCTAssertEqual(ExtensionDispatcher.AvailabilityReportTrigger.flowDecision.rawValue, "flow-decision")
    }

    func testIpcErrorClassIsTheCaseNameOnly() {
        let cases: [(IPCClientError, String)] = [
            (.alreadyStarted, "alreadyStarted"),
            (.notStarted, "notStarted"),
            (.transportClosed, "transportClosed"),
            (.connectFailed(planted), "connectFailed"),
            (.framingError(planted), "framingError"),
            (.envelopeMalformed(planted), "envelopeMalformed"),
            (.handshakeTimeout, "handshakeTimeout"),
            (.handshakeRejected(planted), "handshakeRejected"),
            (.socketPathTooLong(maxBytes: 104, actual: 140), "socketPathTooLong"),
            (.sendFailed("send() errno=32"), "sendFailed/send-errno-32"),
            (.sendFailed(planted), "sendFailed/other"),
            (.sendBeforeHandshake, "sendBeforeHandshake"),
        ]
        for (error, expected) in cases {
            XCTAssertEqual(ExtensionDispatcher.ipcErrorClass(error), expected)
        }
    }
}
