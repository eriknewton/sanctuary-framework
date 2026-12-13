//
// DiagnosticClassTests.swift
//
// The public diagnostic tokens on ExtensionDispatcher are source literals
// (`StaticString`); these tests pin which literal each input maps to, so no
// associated detail, path, received bytes or rule id is published.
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
            XCTAssertEqual(ExtensionDispatcher.signingErrorClass(error).description, expected)
        }
    }

    func testSendFailureClassPublishesOnlyANamedErrno() {
        let cases: [(String, String)] = [
            ("send() errno=35", "send-errno/EAGAIN"),
            ("send() errno=32", "send-errno/EPIPE"),
            ("send() errno=999", "send-errno/other"),
            ("send() errno=35 (Resource temporarily unavailable)", "send-errno/EAGAIN"),
            ("send() errno=35\(planted)", "send-errno/EAGAIN"),
            ("send() errno=3535", "send-errno/other"),
            ("send() errno=", "send-errno/other"),
            ("send() errno=\(planted)", "send-errno/other"),
            ("short write: 10 of 20 bytes", "short-write"),
            ("envelope body is not valid utf-8", "envelope-not-utf8"),
            ("send queue full: 4096 sends waiting", "send-queue-full"),
            ("send queue full: 1048576 bytes held", "send-queue-full"),
            ("send stalled: 512 bytes held", "send-stalled"),
            ("no transport-closed listener registered", "no-transport-listener"),
            (planted, "other"),
        ]
        for (reason, expected) in cases {
            XCTAssertEqual(ExtensionDispatcher.sendFailureClass(reason).description, expected, reason)
        }
    }

    func testPublishedTokensMatchTheirCaseNames() {
        typealias Reason = ExtensionDispatcher.ReconnectReason
        let states: [ExtensionDispatcher.ConnectionState] = [.disconnected, .handshaking, .connected, .retrying, .deadChannel]
        for state in states {
            // Byte-identical to the pre-token log text.
            XCTAssertEqual(state.token.description, String(describing: state))
            XCTAssertEqual(Reason.lazyRebind(verdictWhile: state).token.description, "lazy-rebind (verdict-while-\(String(describing: state)))")
        }
        XCTAssertEqual(Reason.startFailure(.initial).token.description, "start failure (initial)")
        XCTAssertEqual(Reason.startFailure(.retry).token.description, "start failure (retry)")
        XCTAssertEqual(Reason.transportDropped.token.description, "transport dropped")
        XCTAssertEqual(ExtensionDispatcher.AvailabilityReportTrigger.flowDecision.token.description, "flow-decision")
        XCTAssertEqual(ExtensionDispatcher.StartTrigger.retry.token.description, "retry")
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
            (.sendFailed("send() errno=32"), "sendFailed"),
            (.sendFailed(planted), "sendFailed"),
            (.sendBeforeHandshake, "sendBeforeHandshake"),
        ]
        for (error, expected) in cases {
            XCTAssertEqual(ExtensionDispatcher.ipcErrorClass(error).description, expected)
        }
    }
}
