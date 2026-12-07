//
// ExtensionDispatcherFlowBurstTests.swift
//
// Wired-consumer test: a connected dispatcher over a real authenticated
// socketpair receives many verdicts at once. Every flow decision must arrive;
// the availability reports must not scale with the number of flows.
//

import XCTest
import CryptoKit
import Darwin
@testable import CastleWallFilter
@testable import CastleWallIPC

final class ExtensionDispatcherFlowBurstTests: XCTestCase {
    private static let burstFlows = 50

    func testAFlowBurstSendsEveryDecisionButNotAReportPerFlow() async throws {
        let daemon = try ReadingDaemon()
        defer { daemon.stop() }
        let dispatcher = ExtensionDispatcher(
            engine: FlowEvaluatorEngine(),
            ipcClient: daemon.makeClient(),
            auditProducerSigner: ExtensionDispatcherTests.ImmediateAuditProducerSigner(
                privateKey: Curve25519.Signing.PrivateKey()
            ),
            auditProducerChain: AuditProducerChain(stateStore: VolatileAuditProducerChainStateStore()),
            sendErrorHandler: { error in XCTFail("unexpected send error: \(error)") }
        )
        defer { dispatcher.stop() }
        let live = await dispatcher.start()
        XCTAssertTrue(live)

        for index in 0..<Self.burstFlows {
            dispatcher.notifyVerdict(.allow(matchedRuleId: "r-\(index)"), for: Self.flow())
        }

        // Well inside the 5 s report timer, so only connect and flow triggers count.
        let counts = daemon.countFrames(untilFlowDecisions: Self.burstFlows, timeoutSeconds: 3)
        XCTAssertEqual(counts.flowDecisions, Self.burstFlows, "every flow decision must reach the daemon")
        // Exactly one for "connected" plus one flow-triggered report inside the
        // minimum interval (`flowDecisionAvailabilityReportMinIntervalSeconds`):
        // the flow report proves the claim on the verdict path ran and returned.
        XCTAssertEqual(counts.availabilityReports, 2)
        // The state queue still answers after the burst (a verdict that wedged
        // it would hang this read).
        XCTAssertGreaterThanOrEqual(dispatcher.reconnectScheduledCount, 0)
    }

    func testARefusalForASendMadeOnTheStateQueueReconnectsInsteadOfTrapping() async throws {
        let daemon = try ReadingDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(maxWaitingSends: 1)
        let errors = DispatcherErrorLog()
        let dispatcher = ExtensionDispatcher(
            engine: FlowEvaluatorEngine(),
            ipcClient: client,
            auditProducerSigner: ExtensionDispatcherTests.ImmediateAuditProducerSigner(
                privateKey: Curve25519.Signing.PrivateKey()
            ),
            auditProducerChain: AuditProducerChain(stateStore: VolatileAuditProducerChainStateStore()),
            sendErrorHandler: errors.record
        )
        defer { dispatcher.stop() }
        let live = await dispatcher.start()
        XCTAssertTrue(live)
        // Let the connect-time sends drain, then hold the client queue with
        // its one waiting slot taken.
        try await Task.sleep(nanoseconds: 100_000_000)
        client.queue.async { Darwin.usleep(200_000) }
        client.send(.handshakeChallenge(nonceB64url: "AA"))
        // No manifest has arrived, so the first verdict sends the
        // provider-unbound audit from the dispatcher's state queue; it is
        // refused, and handling that refusal re-enters the state queue.
        dispatcher.notifyVerdict(.allow(matchedRuleId: "r-0"), for: Self.flow())
        try await Task.sleep(nanoseconds: 500_000_000)
        // The overflow fails the link once, through the transport-closed
        // listener; the dispatcher schedules its reconnect from there.
        XCTAssertGreaterThanOrEqual(dispatcher.reconnectScheduledCount, 1)
    }

    private static func flow() -> FilterFlowDescriptor {
        return FilterFlowDescriptor(
            sourceAppIdentifier: "ai.sanctuaryprotocol.test",
            agentId: "agent-7",
            templateId: "coding-assistant",
            destinationHost: "api.anthropic.com",
            destinationIp: "104.18.32.10",
            destinationPort: 443,
            networkProtocol: .tcp,
            hostnameSource: "sni",
            opaqueDestination: false,
            sourceRuid: 0,
            sourceUnattributed: false
        )
    }
}

/// A pinned daemon over a socketpair that authenticates the client and then
/// reads and counts whatever the dispatcher sends.
private final class ReadingDaemon {
    let path = "socketpair://cw-flow-burst-\(UUID().uuidString)"
    private var clientFD: Int32
    private var daemonFD: Int32
    private let signing = Curve25519.Signing.PrivateKey()

    init() throws {
        var fds = [Int32](repeating: -1, count: 2)
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        clientFD = fds[0]
        daemonFD = fds[1]
        // The production connector sets O_NONBLOCK; the socketpair must match it.
        let flags = Darwin.fcntl(clientFD, F_GETFL, 0)
        _ = Darwin.fcntl(clientFD, F_SETFL, flags | O_NONBLOCK)
        let nonce = Data(repeating: 0x52, count: CastleWallConstants.challengeNonceBytes)
        try write(.handshakeChallenge(nonceB64url: Base64URL.encode(nonce)), method: "handshake_challenge")
        try write(.handshakeResponse(HandshakeResponseBody(
            fortressId: "fortress-burst",
            signingKeyId: "identity-v1",
            nonceSignatureB64url: Base64URL.encode(try signing.signature(for: nonce))
        )), method: "handshake_response")
    }

    func makeClient(maxWaitingSends: Int = IPCClientOptions.defaultMaxWaitingSends) -> IPCClient {
        let fd = clientFD
        clientFD = -1
        return IPCClient(
            options: IPCClientOptions(path: path, maxWaitingSends: maxWaitingSends),
            pinnedPublicKey: signing.publicKey.rawRepresentation,
            socketConnector: { _ in fd }
        )
    }

    func countFrames(untilFlowDecisions target: Int, timeoutSeconds: TimeInterval) -> (flowDecisions: Int, availabilityReports: Int) {
        var flowDecisions = 0
        var availabilityReports = 0
        var inbound = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        // Read a little past the last decision so a trailing report is counted too.
        var settleUntil: Date?
        while Date() < (settleUntil ?? deadline) {
            var pollFD = pollfd(fd: daemonFD, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&pollFD, 1, 50) > 0 else { continue }
            let n = Darwin.recv(daemonFD, &buffer, buffer.count, 0)
            guard n > 0 else { break }
            inbound.append(contentsOf: buffer.prefix(n))
            while case .complete(let body, let consumed) = Framing.parseFrame(inbound) {
                inbound.removeSubrange(0..<consumed)
                guard let data = body.data(using: .utf8),
                      let envelope = try? JSONDecoder().decode(MessageEnvelope.self, from: data) else { continue }
                switch envelope.params {
                case .flowDecisionRecorded: flowDecisions += 1
                case .enforcementAvailabilityReport: availabilityReports += 1
                default: break
                }
            }
            if flowDecisions >= target && settleUntil == nil {
                settleUntil = Date().addingTimeInterval(0.2)
            }
        }
        return (flowDecisions, availabilityReports)
    }

    func stop() {
        if clientFD >= 0 { _ = Darwin.close(clientFD); clientFD = -1 }
        if daemonFD >= 0 { _ = Darwin.close(daemonFD); daemonFD = -1 }
    }

    deinit { stop() }

    private func write(_ message: IpcMessage, method: String) throws {
        let envelope = MessageEnvelope(
            jsonrpc: "2.0",
            method: "\(CastleWallConstants.ipcNamespace).\(method)",
            params: message
        )
        let bytes = Framing.frame(String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self))
        try bytes.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var written = 0
            while written < bytes.count {
                let n = Darwin.send(daemonFD, base.advanced(by: written), bytes.count - written, 0)
                guard n > 0 else { throw POSIXError(.EPIPE) }
                written += n
            }
        }
    }
}

private final class DispatcherErrorLog {
    private let lock = NSLock()
    private var errors: [IPCClientError] = []
    func record(_ error: IPCClientError) { lock.lock(); errors.append(error); lock.unlock() }
    var all: [IPCClientError] { lock.lock(); defer { lock.unlock() }; return errors }
}
