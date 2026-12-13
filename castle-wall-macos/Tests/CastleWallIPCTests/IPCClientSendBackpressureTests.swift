//
// IPCClientSendBackpressureTests.swift
//
// Outbound flow control in the extension's IPC client: a full socket is
// backpressure, not a dead link; held bytes and held-frame age are bounded;
// a write to a closed peer cannot raise SIGPIPE. Real socketpair, small send
// buffer, and a reader the test controls.
//

import XCTest
import CryptoKit
import Darwin
@testable import CastleWallIPC

final class IPCClientSendBackpressureTests: XCTestCase {
    private static let burstFrames = 300

    func testFramesBeyondTheSocketBufferAreDeliveredWholeAndInOrder() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        client.setTransportClosedListener { error in XCTFail("link failed: \(error)") }
        _ = try await client.start()

        let errors = ErrorLog()
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index), onError: errors.record)
        }
        // Let the frames meet a full socket while the reader is paused.
        try await Task.sleep(nanoseconds: 200_000_000)
        daemon.resumeReading()

        let markers = daemon.readMarkers(atMost: Self.burstFrames, timeoutSeconds: 5)
        XCTAssertEqual(errors.all, [], "a full socket must not surface as a send failure")
        XCTAssertEqual(markers, (0..<Self.burstFrames).map { "m-\($0)" })
    }

    func testAReaderThatTakesNothingFailsTheLinkOnceAFrameAgesOut() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: 0.3))
        defer { client.close() }
        let closed = expectation(description: "transport failed after the age bound")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()

        let errors = ErrorLog()
        let admitGate = DispatchSemaphore(value: 0)
        client.queue.async { admitGate.wait() }
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index), onError: errors.record)
        }
        admitGate.signal()
        await fulfillment(of: [closed], timeout: 3)
        XCTAssertEqual(errors.all, [], "held frames are dropped with the link, not reported one by one")
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send stalled:"), detail)
    }

    func testAReaderThatDrainsATrickleStillFailsTheLinkOnceAFrameAgesOut() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: 0.3))
        defer { client.close() }
        let closed = expectation(description: "transport failed although bytes kept moving")
        client.setTransportClosedListener { _ in closed.fulfill() }
        _ = try await client.start()

        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index))
        }
        // Progress every 50 ms keeps a progress-based timer from ever firing;
        // the age bound must fire anyway.
        daemon.trickle(bytesPerTick: 64, tickMilliseconds: 50, forSeconds: 3)
        await fulfillment(of: [closed], timeout: 3)
    }

    func testEveryConnectionSuppressesSigpipe() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let fd = daemon.clientDescriptor
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        _ = try await client.start()

        var value: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        XCTAssertEqual(Darwin.getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &value, &length), 0)
        XCTAssertEqual(value, 1, "a write to a closed peer must return EPIPE, not raise SIGPIPE")
    }

    func testEveryConnectionIsMadeNonBlocking() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let fd = daemon.clientDescriptor
        // An injected descriptor that arrives blocking.
        _ = Darwin.fcntl(fd, F_SETFL, Darwin.fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK)
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        _ = try await client.start()
        XCTAssertNotEqual(Darwin.fcntl(fd, F_GETFL, 0) & O_NONBLOCK, 0, "a blocking send could outlast the age bound")
    }

    func testAPeerThatClosesWhileFramesAreHeldFailsTheLinkWithoutKillingTheProcess() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        let closed = expectation(description: "transport failed after the peer closed")
        client.setTransportClosedListener { _ in closed.fulfill() }
        _ = try await client.start()

        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index))
        }
        try await Task.sleep(nanoseconds: 50_000_000)
        daemon.closeDaemonSide()
        // Reaching the assertion at all means no SIGPIPE ended the test process.
        await fulfillment(of: [closed], timeout: 3)
    }

    func testAFullQueueFailsTheLinkLoudlyAndNeverDropsAFrameAlone() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path,
            maxPendingOutboundBytes: 4096,
            maxHeldFrameAgeSeconds: 30
        ))
        defer { client.close() }
        let closed = expectation(description: "transport failed at the cap")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()

        let errors = ErrorLog()
        let admitGate = DispatchSemaphore(value: 0)
        client.queue.async { admitGate.wait() }
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index), onError: errors.record)
        }
        admitGate.signal()
        await fulfillment(of: [closed], timeout: 3)
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send queue full:"), detail)
        // Sends admitted while the link was up and run after it failed are
        // reported lost with the link, never as "before the handshake".
        XCTAssertTrue(errors.all.allSatisfy { $0 == .transportClosed }, "\(errors.all)")

        // What reached the daemon is a gap-free prefix of whole frames.
        daemon.resumeReading()
        let delivered = daemon.readMarkers(atMost: Self.burstFrames, timeoutSeconds: 1)
        XCTAssertEqual(delivered, (0..<delivered.count).map { "m-\($0)" })
    }

    func testAFrameThatAgedOutWhileTheClientWasStalledIsNeverWritten() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let ageBound: TimeInterval = 0.2
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: ageBound))
        defer { client.close() }
        let closed = expectation(description: "transport failed on the aged frame")
        client.setTransportClosedListener { _ in closed.fulfill() }
        _ = try await client.start()

        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index))
        }
        // Stall the client's queue well past the age bound while the daemon
        // drains its socket, so the first flush after the stall finds a
        // writable socket and only expired frames to write.
        let stall: TimeInterval = 0.5
        let started = Date()
        client.queue.async { Darwin.usleep(useconds_t(stall * 1_000_000)) }
        daemon.resumeReading()
        let arrivals = daemon.readMarkerArrivals(forSeconds: stall + 0.5)
        await fulfillment(of: [closed], timeout: 2)

        let late = arrivals.filter { $0.at.timeIntervalSince(started) > stall - 0.05 }
        XCTAssertFalse(arrivals.isEmpty, "the socket's own buffer still drains")
        XCTAssertEqual(late.map { $0.marker }, [], "no frame may reach the daemon after its age bound")
    }

    func testAWriteDelayedPastTheAgeBoundPartWayThroughSendsNothingMore() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let ageBound: TimeInterval = 0.3
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: ageBound))
        defer { client.close() }
        let closed = expectation(description: "transport failed at the deadline")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index))
        }
        // Once the burst is queued, delay the next send attempt (inside a
        // flush, with frames still young) past the age bound while the daemon
        // drains everything already written.
        let resumedAt = LockedDate()
        client.queue.sync {
            var fired = false
            client.beforeEachSendForTesting = {
                guard !fired else { return }
                fired = true
                Darwin.usleep(useconds_t((ageBound + 0.2) * 1_000_000))
                resumedAt.set(Date())
            }
        }
        daemon.resumeReading()
        let arrivals = daemon.readMarkerArrivals(forSeconds: ageBound + 0.8)
        await fulfillment(of: [closed], timeout: 2)

        guard let resumed = resumedAt.value else { return XCTFail("the delayed send never ran") }
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send stalled:"), detail)
        // The pause is long enough for the daemon to drain every byte written
        // before it, so anything that arrives afterwards was sent afterwards.
        let late = arrivals.filter { $0.at > resumed }
        XCTAssertEqual(late.map { $0.marker }, [], "nothing may be sent after the deadline passed mid-write")
    }

    func testASendThatFailsOutrightFailsTheLinkRatherThanDroppingTheFrame() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let fd = daemon.clientDescriptor
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        let closed = expectation(description: "transport failed on the refused send")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()
        // The client's write side closes just before its next send, with
        // nothing held and the read side still open, so no end-of-stream can
        // fail the link first: only the send itself fails, before any byte.
        client.queue.sync {
            client.beforeEachSendForTesting = { _ = Darwin.shutdown(fd, SHUT_WR) }
        }
        let errors = ErrorLog()
        client.send(Self.marker(0), onError: errors.record)
        await fulfillment(of: [closed], timeout: 2)
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send() errno="), detail)
        XCTAssertEqual(errors.all, [], "the failure is the link's, not a per-frame drop")
    }

    func testAFrameSentWhileTheClientQueueIsStalledAgesFromTheCallersSend() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let ageBound: TimeInterval = 0.2
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: ageBound))
        defer { client.close() }
        let closed = expectation(description: "transport failed on the frame that aged while waiting")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()
        // Stall the queue BEFORE the send, past the age bound, with the daemon
        // reading and the socket empty: only the waiting time can expire it.
        client.queue.async { Darwin.usleep(useconds_t((ageBound + 0.2) * 1_000_000)) }
        client.send(Self.marker(0))
        daemon.resumeReading()
        let arrivals = daemon.readMarkerArrivals(forSeconds: ageBound + 0.6)
        await fulfillment(of: [closed], timeout: 2)
        XCTAssertEqual(arrivals.map { $0.marker }, [], "a frame past its bound is never written")
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send stalled:"), detail)
    }

    func testTooManySendsWaitingForAStalledQueueFailTheLinkAsAWhole() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let waitingLimit = 8
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path,
            maxHeldFrameAgeSeconds: 30,
            maxWaitingSends: waitingLimit
        ))
        defer { client.close() }
        let closed = expectation(description: "transport failed past the waiting limit")
        let reason = ErrorLog()
        client.setTransportClosedListener { error in
            reason.record(error)
            closed.fulfill()
        }
        _ = try await client.start()
        client.queue.async { Darwin.usleep(200_000) }
        let errors = ErrorLog()
        for index in 0..<(waitingLimit * 3) {
            client.send(Self.marker(index), onError: errors.record)
        }
        daemon.resumeReading()
        let delivered = daemon.readMarkers(atMost: waitingLimit * 3, timeoutSeconds: 1)
        await fulfillment(of: [closed], timeout: 2)
        guard case .sendFailed(let detail)? = reason.all.first else {
            return XCTFail("expected sendFailed, got \(reason.all)")
        }
        XCTAssertTrue(detail.hasPrefix("send queue full:"), detail)
        // Every refused send was told so; the admitted ones went out.
        // On a live session the one link failure above reports the whole wave;
        // no refusal is delivered afterwards, where it would reach the next link.
        XCTAssertEqual(errors.all, [])
        // Only the admitted sends can reach the daemon, as a gap-free prefix.
        XCTAssertLessThanOrEqual(delivered.count, waitingLimit)
        XCTAssertEqual(delivered, (0..<delivered.count).map { "m-\($0)" })
    }

    func testConcurrentSendersKeepHeldFramesInAcceptanceOrder() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: 30))
        defer { client.close() }
        client.setTransportClosedListener { error in XCTFail("link failed: \(error)") }
        _ = try await client.start()
        // Many threads send at once into a full socket; holdFrame asserts that
        // every held frame is no older than the one before it.
        let senders = 8, perSender = 40
        DispatchQueue.concurrentPerform(iterations: senders) { sender in
            for index in 0..<perSender {
                client.send(Self.marker(sender * perSender + index))
            }
        }
        daemon.resumeReading()
        let delivered = daemon.readMarkers(atMost: senders * perSender, timeoutSeconds: 3)
        XCTAssertEqual(Set(delivered).count, senders * perSender, "every frame arrives exactly once")
    }

    func testAWaitingOverflowBeforeTheHandshakeLeavesStartToComplete() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxWaitingSends: 2))
        defer { client.close() }
        // Stall the queue so the sends wait and overflow before any session exists.
        client.queue.async { Darwin.usleep(100_000) }
        let errors = ErrorLog()
        for index in 0..<6 {
            client.send(Self.marker(index), onError: errors.record)
        }
        let started = try await client.start()
        _ = started // the handshake completed despite the earlier overflow
        // Every send is reported: the admitted ones ran before the session
        // existed, the rest were refused at the waiting limit.
        XCTAssertEqual(errors.all.filter { $0 == .sendBeforeHandshake }.count, 2, "\(errors.all)")
        // At most the waiting limit of refusals is held for delivery; before a
        // session exists those sends carry no session record to lose.
        XCTAssertEqual(errors.all.filter { $0 == .sendFailed("send queue full: 2 sends waiting") }.count, 2, "\(errors.all)")
        XCTAssertEqual(errors.all.count, 4)
    }

    func testARefusedSendIsReportedOffTheCallersStack() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxWaitingSends: 1))
        defer { client.close() }
        _ = try await client.start()
        client.queue.async { Darwin.usleep(100_000) }
        client.send(Self.marker(0))
        let reported = expectation(description: "refusal reported")
        let insideSend = LockedFlag()
        let reentered = LockedFlag()
        insideSend.set(true)
        client.send(Self.marker(1)) { error in
            if insideSend.get() { reentered.set(true) }
            XCTAssertEqual(error, .sendFailed("send queue full: 1 sends waiting"))
            reported.fulfill()
        }
        insideSend.set(false)
        await fulfillment(of: [reported], timeout: 2)
        XCTAssertFalse(reentered.get(), "the refusal ran on the caller's stack")
    }

    func testRepeatedOverflowWavesRetainAtMostTheWaitingLimitOfRefusals() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let waitingLimit = 4
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path, maxHeldFrameAgeSeconds: 30, maxWaitingSends: waitingLimit
        ))
        defer { client.close() }
        let failures = ErrorLog()
        client.setTransportClosedListener(failures.record)
        _ = try await client.start()
        client.queue.async { Darwin.usleep(200_000) }
        let refusals = ErrorLog()
        for wave in 0..<5 {
            for index in 0..<(waitingLimit * 10) {
                client.send(Self.marker(wave * 1000 + index), onError: refusals.record)
            }
        }
        try await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertEqual(failures.all.count, 1, "one overflow fails one link")
        XCTAssertLessThanOrEqual(
            refusals.all.filter { $0 == .sendFailed("send queue full: \(waitingLimit) sends waiting") }.count,
            waitingLimit,
            "refusal callbacks held during one stall are bounded"
        )
    }

    func testASessionSendWithoutATransportListenerIsRefused() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        _ = try await client.start()
        let refused = expectation(description: "send refused")
        client.send(Self.marker(0)) { error in
            XCTAssertEqual(error, .sendFailed("no transport-closed listener registered"))
            refused.fulfill()
        }
        await fulfillment(of: [refused], timeout: 2)
        daemon.resumeReading()
        XCTAssertEqual(daemon.readMarkers(atMost: 1, timeoutSeconds: 0.3), [], "nothing may go out with nowhere to report its loss")
    }

    func testFramesHeldWhenTheListenerIsClearedAreReportedToTheirCallersOnPeerClose() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: 30))
        defer { client.close() }
        client.setTransportClosedListener { _ in }
        _ = try await client.start()
        let errors = ErrorLog()
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index), onError: errors.record)
        }
        // The owner clears its listener (as the dispatcher does on stop), then
        // the peer goes away: the receive side ends the session.
        client.setTransportClosedListener(nil)
        client.queue.sync {}
        daemon.closeDaemonSide()
        try await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertFalse(errors.all.isEmpty, "held frames lost on a receive-side failure were not reported")
        XCTAssertTrue(errors.all.allSatisfy { $0 != .sendBeforeHandshake }, "\(errors.all)")
    }

    func testAnExplicitCloseReportsEveryHeldFrameToItsCaller() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxHeldFrameAgeSeconds: 30))
        client.setTransportClosedListener { _ in }
        _ = try await client.start()
        let errors = ErrorLog()
        for index in 0..<Self.burstFrames {
            client.send(Self.marker(index), onError: errors.record)
        }
        client.queue.sync {}
        client.close()
        client.queue.sync {}
        XCTAssertFalse(errors.all.isEmpty, "frames held at close were not reported")
        XCTAssertTrue(errors.all.allSatisfy { $0 == .transportClosed }, "\(errors.all)")
    }

    func testAnOverflowFromBeforeTheSessionNeverFailsTheSessionThatCameUp() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path))
        defer { client.close() }
        let failures = ErrorLog()
        client.setTransportClosedListener(failures.record)
        _ = try await client.start()
        // An overflow signalled before any session (or on an earlier one) is
        // handled after this session is live: it must leave the session up.
        client.queue.sync {
            client.failForWaitingOverflow(limit: 1, session: client.sessionEpoch - 1)
        }
        XCTAssertEqual(failures.all, [], "a stale overflow failed the current session")
        let delivered = expectation(description: "the session still sends")
        client.send(Self.marker(0)) { error in XCTFail("send failed: \(error)") }
        client.queue.async { delivered.fulfill() }
        await fulfillment(of: [delivered], timeout: 2)
        daemon.resumeReading()
        XCTAssertEqual(daemon.readMarkers(atMost: 1, timeoutSeconds: 1), ["m-0"])
    }

    func testAnOverflowFailureQueuedForAnEarlierSessionNeverHidesOneOnTheLiveSession() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let waitingLimit = 2
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path, maxHeldFrameAgeSeconds: 30, maxWaitingSends: waitingLimit
        ))
        defer { client.close() }
        let failures = ErrorLog()
        let failed = expectation(description: "the overflow on the live session failed the link")
        client.setTransportClosedListener { error in
            failures.record(error)
            failed.fulfill()
        }
        _ = try await client.start()
        // A link failure is still queued for an earlier session's overflow
        // when this session overflows, with no callback of its own to report
        // to: this session must queue its own failure, not lean on that one.
        client.queue.sync { client.noteOverflowFailureQueuedForTesting(session: client.sessionEpoch - 1) }
        client.queue.async { Darwin.usleep(100_000) }
        for index in 0..<(waitingLimit + 1) {
            client.send(Self.marker(index))
        }
        await fulfillment(of: [failed], timeout: 2)
        XCTAssertEqual(failures.all, [.sendFailed("send queue full: \(waitingLimit) sends waiting")])
    }

    func testACloseQueuedBeforeAnOverflowStillReportsTheOverflowAsALinkFailure() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path, maxHeldFrameAgeSeconds: 30, maxWaitingSends: 1
        ))
        let failures = ErrorLog()
        let failed = expectation(description: "the overflow's link failure reached the listener")
        client.setTransportClosedListener { error in
            failures.record(error)
            failed.fulfill()
        }
        _ = try await client.start()
        // A takes the one waiting slot; the close is queued behind it; B and C
        // then overflow the live session. C's callback is past the cap and is
        // dropped on the strength of the overflow's link failure, so the close
        // must report that failure rather than end the session quietly.
        client.queue.async { Darwin.usleep(100_000) }
        let errors = ErrorLog()
        client.send(Self.marker(0), onError: errors.record)
        client.close()
        client.send(Self.marker(1), onError: errors.record)
        client.send(Self.marker(2), onError: errors.record)
        await fulfillment(of: [failed], timeout: 2)
        client.queue.sync {}
        XCTAssertEqual(failures.all, [.sendFailed("send queue full: 1 sends waiting")])
    }

    func testACloseQueuedAheadOfTheSendsStillEndsAnOverflowedSessionAsAFailure() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(
            path: daemon.path, maxHeldFrameAgeSeconds: 30, maxWaitingSends: 1
        ))
        let failures = ErrorLog()
        let failed = expectation(description: "the overflowed session ended as a failure")
        client.setTransportClosedListener { error in
            failures.record(error)
            failed.fulfill()
        }
        _ = try await client.start()
        // The close is queued first; A is admitted behind it and B and C
        // overflow the still-live session, C's callback past the cap. The
        // session overflowed, so the close must end it as a failure.
        client.queue.async { Darwin.usleep(100_000) }
        client.close()
        let errors = ErrorLog()
        client.send(Self.marker(0), onError: errors.record)
        client.send(Self.marker(1), onError: errors.record)
        client.send(Self.marker(2), onError: errors.record)
        await fulfillment(of: [failed], timeout: 2)
        client.queue.sync {}
        XCTAssertEqual(failures.all, [.sendFailed("send queue full: 1 sends waiting")])
    }

    func testASendRefusedWhileTheListenerRunsIsStillReported() async throws {
        let daemon = try PausedReaderDaemon()
        defer { daemon.stop() }
        let client = daemon.makeClient(options: IPCClientOptions(path: daemon.path, maxWaitingSends: 1))
        defer { client.close() }
        let duringListener = ErrorLog()
        let reported = expectation(description: "the refusal made during the listener is reported")
        client.setTransportClosedListener { _ in
            // The queue is busy running this listener, so the first send takes
            // the one waiting slot and the second is refused.
            client.send(Self.marker(100))
            client.send(Self.marker(101)) { error in
                duringListener.record(error)
                reported.fulfill()
            }
        }
        _ = try await client.start()
        client.queue.async { Darwin.usleep(100_000) }
        client.send(Self.marker(0))
        client.send(Self.marker(1))
        await fulfillment(of: [reported], timeout: 2)
        XCTAssertEqual(duringListener.all, [.sendFailed("send queue full: 1 sends waiting")])
    }

    private static func marker(_ index: Int) -> IpcMessage {
        return .manifestUpdated(ManifestUpdatedBody(manifestSignatureB64url: "m-\(index)", rules: []))
    }
}

private final class LockedDate {
    private let lock = NSLock()
    private var stored: Date?
    func set(_ date: Date) { lock.lock(); stored = date; lock.unlock() }
    var value: Date? { lock.lock(); defer { lock.unlock() }; return stored }
}

private final class ErrorLog {
    private let lock = NSLock()
    private var errors: [IPCClientError] = []

    func record(_ error: IPCClientError) {
        lock.lock()
        errors.append(error)
        lock.unlock()
    }

    var all: [IPCClientError] {
        lock.lock()
        defer { lock.unlock() }
        return errors
    }
}

/// A pinned daemon over a socketpair: it authenticates the client at once,
/// then reads nothing until `resumeReading()`.
private final class PausedReaderDaemon {
    let path = "socketpair://cw-backpressure-\(UUID().uuidString)"
    private var clientFD: Int32
    private var daemonFD: Int32
    private let signing = Curve25519.Signing.PrivateKey()
    private let reading = DispatchSemaphore(value: 0)
    private var inbound = Data()
    private let trickleRunning = LockedFlag()

    init() throws {
        var fds = [Int32](repeating: -1, count: 2)
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        clientFD = fds[0]
        daemonFD = fds[1]
        var size = IPCClientSendBackpressureTestsBufferSize.bytes
        _ = Darwin.setsockopt(clientFD, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(daemonFD, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        // The production connector sets O_NONBLOCK; the socketpair must match it.
        let flags = Darwin.fcntl(clientFD, F_GETFL, 0)
        _ = Darwin.fcntl(clientFD, F_SETFL, flags | O_NONBLOCK)
        try authenticate()
    }

    func makeClient(options: IPCClientOptions) -> IPCClient {
        let fd = clientFD
        clientFD = -1
        return IPCClient(
            options: options,
            pinnedPublicKey: signing.publicKey.rawRepresentation,
            socketConnector: { _ in fd }
        )
    }

    var clientDescriptor: Int32 { clientFD }

    func resumeReading() {
        reading.signal()
    }

    func closeDaemonSide() {
        trickleRunning.withLock { trickleRunning.setLocked(false) }
        if daemonFD >= 0 { _ = Darwin.close(daemonFD); daemonFD = -1 }
    }

    /// Read a few bytes per tick on a background queue, discarding them. The
    /// loop ends when the daemon stops, so it can never read a later test's
    /// reused descriptor.
    func trickle(bytesPerTick: Int, tickMilliseconds: Int, forSeconds: TimeInterval) {
        let fd = daemonFD
        let running = trickleRunning
        running.set(true)
        DispatchQueue.global().async {
            let deadline = Date().addingTimeInterval(forSeconds)
            var buffer = [UInt8](repeating: 0, count: bytesPerTick)
            while Date() < deadline && running.get() {
                running.withLock { if running.getLocked() { _ = Darwin.recv(fd, &buffer, bytesPerTick, MSG_DONTWAIT) } }
                Darwin.usleep(useconds_t(tickMilliseconds * 1000))
            }
        }
    }

    /// Read marker frames for a fixed time, noting when each arrived.
    func readMarkerArrivals(forSeconds seconds: TimeInterval) -> [(marker: String, at: Date)] {
        var arrivals: [(marker: String, at: Date)] = []
        let deadline = Date().addingTimeInterval(seconds)
        var buffer = [UInt8](repeating: 0, count: 4096)
        while Date() < deadline {
            var pollFD = pollfd(fd: daemonFD, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&pollFD, 1, 20) > 0 else { continue }
            let n = Darwin.recv(daemonFD, &buffer, buffer.count, 0)
            guard n > 0 else { break }
            inbound.append(contentsOf: buffer.prefix(n))
            while case .complete(let body, let consumed) = Framing.parseFrame(inbound) {
                inbound.removeSubrange(0..<consumed)
                if let data = body.data(using: .utf8),
                   let envelope = try? JSONDecoder().decode(MessageEnvelope.self, from: data),
                   case .manifestUpdated(let manifest) = envelope.params {
                    arrivals.append((manifest.manifestSignatureB64url ?? "", Date()))
                }
            }
        }
        return arrivals
    }

    /// Read marker frames until `count` arrive or the deadline passes.
    func readMarkers(atMost count: Int, timeoutSeconds: TimeInterval) -> [String] {
        _ = reading.wait(timeout: .now() + timeoutSeconds)
        var markers: [String] = []
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        var buffer = [UInt8](repeating: 0, count: 4096)
        while markers.count < count && Date() < deadline {
            var pollFD = pollfd(fd: daemonFD, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&pollFD, 1, 50) > 0 else { continue }
            let n = Darwin.recv(daemonFD, &buffer, buffer.count, 0)
            guard n > 0 else { break }
            inbound.append(contentsOf: buffer.prefix(n))
            while case .complete(let body, let consumed) = Framing.parseFrame(inbound) {
                inbound.removeSubrange(0..<consumed)
                if let data = body.data(using: .utf8),
                   let envelope = try? JSONDecoder().decode(MessageEnvelope.self, from: data),
                   case .manifestUpdated(let manifest) = envelope.params {
                    markers.append(manifest.manifestSignatureB64url ?? "")
                }
            }
        }
        return markers
    }

    func stop() {
        // Stop the trickle under its lock before the descriptor can be reused.
        trickleRunning.withLock { trickleRunning.setLocked(false) }
        if clientFD >= 0 { _ = Darwin.close(clientFD); clientFD = -1 }
        if daemonFD >= 0 { _ = Darwin.close(daemonFD); daemonFD = -1 }
    }

    deinit { stop() }

    private func authenticate() throws {
        let nonce = Data(repeating: 0x51, count: CastleWallConstants.challengeNonceBytes)
        try write(.handshakeChallenge(nonceB64url: Base64URL.encode(nonce)))
        try write(.handshakeResponse(HandshakeResponseBody(
            fortressId: "fortress-backpressure",
            signingKeyId: "identity-v1",
            nonceSignatureB64url: Base64URL.encode(try signing.signature(for: nonce))
        )))
    }

    private func write(_ message: IpcMessage) throws {
        let suffix: String
        switch message {
        case .handshakeChallenge: suffix = "handshake_challenge"
        case .handshakeResponse: suffix = "handshake_response"
        default: suffix = "test_message"
        }
        let envelope = MessageEnvelope(
            jsonrpc: "2.0",
            method: "\(CastleWallConstants.ipcNamespace).\(suffix)",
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

private final class LockedFlag {
    private let lock = NSLock()
    private var value = false

    func set(_ newValue: Bool) { withLock { value = newValue } }
    func setLocked(_ newValue: Bool) { value = newValue }
    func getLocked() -> Bool { value }
    func get() -> Bool { withLock { value } }
    func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}

private enum IPCClientSendBackpressureTestsBufferSize {
    /// Small enough that a few dozen frames fill the pair.
    static var bytes: Int32 = 2048
}
