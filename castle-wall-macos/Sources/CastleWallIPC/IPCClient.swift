//
// IPCClient.swift
//
// UDS client speaking the Castle Wall JSON-RPC over LSP-style framing. The
// macOS extension is the *daemon* in the protocol roles, but the OS-level
// connection is initiated FROM the extension TOWARD the Sanctuary main
// process: main hosts the UDS listener at a path the extension resolves via
// `SocketPath.resolve`. This mirrors the Linux topology where main is the
// approver / audit consumer and the kernel-binding daemon is the egress
// chokepoint.
//
// Foundation scope: this client establishes the BSD-socket connection on a
// background thread, frames + sends + receives bytes, and surfaces a
// `start()` entry point that performs the Ed25519 challenge-response
// handshake. No actual filter decisions are exchanged yet; that surface
// lands in Alpha-2.
//

import Foundation
import Darwin

/// Errors emitted by the IPC client.
public enum IPCClientError: Error, Equatable {
    case alreadyStarted
    case notStarted
    case transportClosed
    case connectFailed(String)
    case framingError(String)
    case envelopeMalformed(String)
    case handshakeTimeout
    case handshakeRejected(String)
    case socketPathTooLong(maxBytes: Int, actual: Int)
    case sendFailed(String)
    case sendBeforeHandshake
}

/// Configuration knobs.
public struct IPCClientOptions {
    /// 1 MiB: 128 times the 8 KiB default AF_UNIX stream send buffer on macOS
    /// (`net.local.stream.sendspace`). Bounds the memory the extension holds
    /// for a daemon that is reading slowly.
    public static let defaultMaxPendingOutboundBytes = 1 << 20
    /// A third of the daemon's 30 s availability freshness window
    /// (`DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS` in
    /// `server/src/castle-wall/runtime/enforcement-availability.ts`), so a held
    /// signed snapshot is never delivered with most of that window spent.
    public static let defaultMaxHeldFrameAgeSeconds: TimeInterval = 10.0
    /// 4096 = 1 MiB / 256 bytes: for frames of at least 256 bytes (every signed
    /// record is larger), sends waiting for the client queue cannot hold more
    /// than the held-byte cap.
    public static let defaultMaxWaitingSends = 4096

    public let path: String
    public let handshakeTimeoutSeconds: TimeInterval
    /// Most bytes held while the daemon's socket is full. A frame that would
    /// exceed it fails the link: dropping one frame silently would lose a
    /// one-shot record with no visible gap, so the loss is made loud instead.
    public let maxPendingOutboundBytes: Int
    /// Longest a held frame may wait for the socket. Past it the link is
    /// failed and the dispatcher reconnects, whether or not other bytes are
    /// still trickling out.
    public let maxHeldFrameAgeSeconds: TimeInterval
    /// Most sends accepted but not yet taken up by the client queue. Past it
    /// the link fails as a whole, as at the byte cap.
    public let maxWaitingSends: Int

    public init(
        path: String,
        handshakeTimeoutSeconds: TimeInterval = 5.0,
        maxPendingOutboundBytes: Int = IPCClientOptions.defaultMaxPendingOutboundBytes,
        maxHeldFrameAgeSeconds: TimeInterval = IPCClientOptions.defaultMaxHeldFrameAgeSeconds,
        maxWaitingSends: Int = IPCClientOptions.defaultMaxWaitingSends
    ) {
        self.path = path
        self.handshakeTimeoutSeconds = handshakeTimeoutSeconds
        self.maxPendingOutboundBytes = maxPendingOutboundBytes
        self.maxHeldFrameAgeSeconds = maxHeldFrameAgeSeconds
        self.maxWaitingSends = maxWaitingSends
    }
}

/// Post-handshake inbound message listener. The dispatcher registers a
/// callback via `setMessageListener` so it can route `manifest_updated`
/// notifications + future `decision_response` envelopes into application
/// state. Callbacks are invoked on the client's internal queue; the
/// dispatcher is responsible for hopping to its own queue if needed.
public typealias IPCMessageListener = (IpcMessage) -> Void

/// Alpha-3 (this build) extends Alpha-1's connect-and-handshake surface
/// with post-handshake send + receive routing. Inbound frames after the
/// handshake completes are decoded into `IpcMessage` and forwarded to the
/// registered listener; the dispatcher (`ExtensionDispatcher`) handles
/// `manifest_updated` and emits `flow_decision_recorded` /
/// `flow_pending_approval` outbound.
///
/// The decision-response round-trip surface (operator approve / deny
/// for uncertain flows) is reserved for the Alpha-4 install scope; the
/// listener surface accepts the envelope today so the dispatcher can
/// route it once that lands.
public final class IPCClient {
    private let options: IPCClientOptions
    private let pinnedPublicKey: Data
    private var socketFD: Int32 = -1
    private var inbound = Data()
    /// Internal (not private) so fault-scheduling tests can stall it.
    let queue: DispatchQueue
    private var receiveSource: DispatchSourceRead?
    /// Framed bytes accepted by `send` but not yet taken by the socket, in
    /// order. Never more than `options.maxPendingOutboundBytes`.
    private var pendingOutbound = Data()
    /// One entry per held frame, oldest first from `heldFramesHead`: the bytes
    /// of it still unwritten and when it was accepted. Bounded with
    /// `pendingOutbound` (every entry holds at least one byte).
    private var heldFrames: [(remaining: Int, acceptedAt: DispatchTime, onError: ((IPCClientError) -> Void)?)] = []
    private var heldFramesHead = 0
    private var outboundFlushTimer: DispatchSourceTimer?
    /// Retry cadence while bytes are held: short against the 5 s report
    /// interval, and at most 200 wakeups a second while the daemon is slow.
    private static let outboundFlushRetryInterval: DispatchTimeInterval = .milliseconds(5)
    private var handshakeContinuation: CheckedContinuation<HandshakeIdentity, Error>?
    private var handshakeIdentity: HandshakeIdentity?
    private var handshakeDeadline: DispatchSourceTimer?
    private var pendingChallengeNonce: Data?
    private var messageListener: IPCMessageListener?
    private var transportClosedListener: ((IPCClientError) -> Void)?
    private let socketConnector: (String) throws -> Int32
    /// Optional closure that re-resolves the daemon socket path on EVERY
    /// `start()`. The macOS daemon writes its authoritative socket path to the
    /// active-config file only once it is up; on a fresh boot the sysext starts
    /// first and would otherwise freeze a stale (home-default) path for the
    /// connection's lifetime, so the reconnect loop spins forever against a
    /// socket that never appears and audit telemetry never reaches the daemon
    /// (Finding B, A1 drill 2026-06-04). Re-resolving per attempt lets the
    /// reconnect loop converge on the daemon's real path once it appears. When
    /// nil, `options.path` is used (the legacy fixed-path behavior).
    private let pathResolver: (() -> String)?

    public init(
        options: IPCClientOptions,
        pinnedPublicKey: Data,
        pathResolver: (() -> String)? = nil
    ) {
        self.options = options
        self.pinnedPublicKey = pinnedPublicKey
        self.queue = DispatchQueue(label: "ai.sanctuaryprotocol.castle-wall.ipc-client")
        self.socketConnector = { path in
            try IPCClient.connectUDS(path: path)
        }
        self.pathResolver = pathResolver
    }

    init(
        options: IPCClientOptions,
        pinnedPublicKey: Data,
        socketConnector: @escaping (String) throws -> Int32,
        pathResolver: (() -> String)? = nil
    ) {
        self.options = options
        self.pinnedPublicKey = pinnedPublicKey
        self.queue = DispatchQueue(label: "ai.sanctuaryprotocol.castle-wall.ipc-client")
        self.socketConnector = socketConnector
        self.pathResolver = pathResolver
    }

    /// Raw Ed25519 public key bytes pinned for the fortress identity.
    /// The dispatcher also uses this key to verify signed manifest
    /// snapshots before the extension trusts IPC-delivered rules.
    public var pinnedPublicKeyBytes: Data {
        return pinnedPublicKey
    }

    /// Register a post-handshake inbound message listener. The callback
    /// fires for every decoded `IpcMessage` received AFTER the handshake
    /// completes (handshake frames are consumed internally). Idempotent;
    /// passing `nil` removes the listener. Thread-safe (synced on the
    /// client's internal queue).
    public func setMessageListener(_ listener: IPCMessageListener?) {
        queue.async {
            self.messageListener = listener
        }
    }

    /// Register a callback invoked when a previously-connected transport
    /// drops after handshake completion.
    public func setTransportClosedListener(_ listener: ((IPCClientError) -> Void)?) {
        queue.async {
            self.transportClosedListener = listener
        }
    }

    /// Send an arbitrary `IpcMessage` over the connection. The message is
    /// JSON-RPC-wrapped using the canonical method name derived from the
    /// `IpcMessage` discriminator, framed per LSP, and written on the
    /// internal queue. Returns immediately; failures surface to the
    /// optional `onError` callback rather than throwing synchronously
    /// (the IPC bridge is fire-and-forget for notifications).
    ///
    /// Requires the handshake to have completed. Sending before handshake
    /// returns `.sendBeforeHandshake` via `onError`. A nil `onError` receives
    /// no per-send report of any kind: link loss then reaches only the
    /// transport-closed listener (if one is registered), and a send refused
    /// for want of a listener, or discarded by an explicit `close()`, is not
    /// reported at all. Pass nil only for a send whose loss needs no report.
    /// With no listener registered (the owner clears it to stop), at most
    /// `maxWaitingSends` refused callers of a session are told individually.
    public func send(
        _ message: IpcMessage,
        onError: ((IPCClientError) -> Void)? = nil
    ) {
        // Admission, the frame's acceptance time and its place on the queue are
        // taken under one lock, so queue order is acceptance order: the first
        // held frame is always the oldest, and a refusal's link failure is
        // queued ahead of every send admitted after it. A frame's age runs from
        // the caller's send, so a stalled queue cannot make an old frame look new.
        waitingSendsLock.lock()
        defer { waitingSendsLock.unlock() }
        let acceptedAt = DispatchTime.now()
        let limit = options.maxWaitingSends
        // The session this send belongs to, or nil before one is live. An
        // overflow and its refusals act only on the session they happened on.
        let session = liveSessionWhileAdmitting ? sessionEpoch : nil
        guard waitingSends < limit else {
            // A refused send is never reported on the caller's stack (a caller
            // that sends from its own serial queue and handles errors there
            // must not be re-entered). Only the callback is retained, never the
            // message, and at most `limit` wait per list.
            if let session {
                // On a live session every overflow is covered by that session's
                // link failure: one is queued per session, so a failure queued
                // for an earlier session (or none) never stands in for this one.
                if overflowFailureQueuedFor != session {
                    overflowFailureQueuedFor = session
                    queue.async { self.failForWaitingOverflow(limit: limit, session: session) }
                }
                // Whichever way the session ends (this failure, another, or an
                // explicit close), it ends reported as a failure: the flag is
                // taken in the same locked step that ends admission.
                liveSessionOverflowed = true
                // The failure reports every refusal at once through the
                // transport-closed listener (a session send requires one); the
                // callbacks are told directly only if the listener is gone.
                if let onError, liveSessionRefusals.count < limit {
                    liveSessionRefusals.append(onError)
                }
            } else if let onError, preSessionRefusals.count < limit {
                // Before a session exists no session record can be lost and
                // there is no link to fail: up to `limit` refusals are reported
                // individually, by one queued block.
                preSessionRefusals.append(onError)
                if !preSessionDeliveryQueued {
                    preSessionDeliveryQueued = true
                    queue.async { self.deliverPreSessionRefusals(limit: limit) }
                }
            }
            return
        }
        waitingSends += 1
        let admittedOnLiveSession = session != nil
        queue.async {
            self.releaseWaitingSend()
            self.processSend(message, acceptedAt: acceptedAt, admittedOnLiveSession: admittedOnLiveSession, onError: onError)
        }
    }

    private func processSend(
        _ message: IpcMessage,
        acceptedAt: DispatchTime,
        admittedOnLiveSession: Bool,
        onError: ((IPCClientError) -> Void)?
    ) {
        guard handshakeIdentity != nil else {
            // A send admitted while a session was live, whose session ended
            // before it ran, is reported to its callback as lost with the link,
            // never as "too early": the caller must treat it as a dropped record.
            onError?(admittedOnLiveSession ? .transportClosed : .sendBeforeHandshake)
            return
        }
        // Link loss must always have somewhere to be reported: a session send
        // is refused unless a transport-closed listener is registered.
        guard transportClosedListener != nil else {
            onError?(.sendFailed("no transport-closed listener registered"))
            return
        }
        guard socketFD >= 0 else {
            onError?(.transportClosed)
            return
        }
        let method = IPCClient.methodSuffix(for: message)
        let envelope = MessageEnvelope(
            jsonrpc: "2.0",
            method: "\(CastleWallConstants.ipcNamespace).\(method)",
            params: message
        )
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.withoutEscapingSlashes]
            let bodyBytes = try encoder.encode(envelope)
            guard let bodyString = String(data: bodyBytes, encoding: .utf8) else {
                onError?(.sendFailed("envelope body is not valid utf-8"))
                return
            }
            let frameBytes = Framing.frame(bodyString)
            enqueueOutbound(frameBytes, acceptedAt: acceptedAt, onError: onError)
        } catch {
            onError?(.sendFailed("\(error)"))
        }
    }

    /// Past the waiting limit on a live session the link fails as a whole.
    /// Queued once per session; the mark clears only after the failure, and
    /// only if no later session has replaced it, so one overflow fails one
    /// link and a later session's overflow is never absorbed by this one.
    func failForWaitingOverflow(limit: Int, session: Int) {
        // Only the session the overflow happened on is failed, and only while
        // it is still the live one: an overflow from a session already gone
        // never tears down the current link. If that session already ended,
        // its refusals were settled when it ended (`endSessionAdmission`).
        waitingSendsLock.lock()
        let current = liveSessionWhileAdmitting ? sessionEpoch : nil
        waitingSendsLock.unlock()
        if session == current, handshakeIdentity != nil {
            failTransport(IPCClient.waitingOverflowError(limit: limit))
        }
        waitingSendsLock.lock()
        if overflowFailureQueuedFor == session { overflowFailureQueuedFor = nil }
        waitingSendsLock.unlock()
    }

    private func deliverPreSessionRefusals(limit: Int) {
        waitingSendsLock.lock()
        let callers = preSessionRefusals
        preSessionRefusals.removeAll(keepingCapacity: false)
        preSessionDeliveryQueued = false
        waitingSendsLock.unlock()
        for caller in callers { caller(IPCClient.waitingOverflowError(limit: limit)) }
    }

    /// The one reason reported for a waiting-limit overflow.
    private static func waitingOverflowError(limit: Int) -> IPCClientError {
        return .sendFailed("send queue full: \(limit) sends waiting")
    }

    private func releaseWaitingSend() {
        waitingSendsLock.lock()
        waitingSends -= 1
        waitingSendsLock.unlock()
    }

    /// Write a frame, holding what the socket cannot take yet. A full socket is
    /// backpressure from a slow reader, not a dead link, so it must never fail
    /// the transport on its own. Order is preserved because a frame never
    /// jumps bytes already held.
    private func enqueueOutbound(_ frameBytes: Data, acceptedAt: DispatchTime, onError: ((IPCClientError) -> Void)?) {
        if !pendingOutbound.isEmpty {
            // Past the cap the link fails as a whole (held frames dropped with
            // it); a frame is never dropped alone, and never split.
            guard pendingOutbound.count + frameBytes.count <= options.maxPendingOutboundBytes else {
                failTransport(.sendFailed("send queue full: \(pendingOutbound.count) bytes held"), alsoNotifying: onError)
                return
            }
            holdFrame(frameBytes[...], acceptedAt: acceptedAt, onError: onError)
            return
        }
        let (written, fatalErrno) = writeNow(frameBytes, notAfter: acceptedAt + options.maxHeldFrameAgeSeconds)
        if let fatalErrno {
            // A send that fails outright fails the link as a whole, whether or
            // not part of this frame reached the wire: the frame is never
            // dropped alone while the session stays up.
            if written > 0 {
                failTransport(.sendFailed("short write: \(written) of \(frameBytes.count) bytes"), alsoNotifying: onError)
            } else {
                failTransport(.sendFailed("send() errno=\(fatalErrno)"), alsoNotifying: onError)
            }
            return
        }
        guard written < frameBytes.count else { return }
        let remainder = frameBytes.dropFirst(written)
        guard remainder.count <= options.maxPendingOutboundBytes else {
            failTransport(.sendFailed("send queue full: frame of \(frameBytes.count) bytes exceeds the cap"), alsoNotifying: onError)
            return
        }
        holdFrame(remainder, acceptedAt: acceptedAt, onError: onError)
        startOutboundFlush()
    }

    private func holdFrame(_ bytes: Data.SubSequence, acceptedAt: DispatchTime, onError: ((IPCClientError) -> Void)?) {
        // Queue order is acceptance order (see `send`), so the held frames stay
        // oldest-first and the first one's deadline bounds them all.
        assert(heldFrames.last.map { $0.acceptedAt <= acceptedAt } ?? true, "held frames out of acceptance order")
        pendingOutbound.append(contentsOf: bytes)
        heldFrames.append((remaining: bytes.count, acceptedAt: acceptedAt, onError: onError))
    }

    /// Retire `count` written bytes from the front of the held frames.
    private func consumeHeld(_ count: Int) {
        pendingOutbound.removeFirst(count)
        var left = count
        while left > 0 && heldFramesHead < heldFrames.count {
            let front = heldFrames[heldFramesHead].remaining
            if front <= left {
                left -= front
                heldFramesHead += 1
            } else {
                heldFrames[heldFramesHead].remaining -= left
                left = 0
            }
        }
        if heldFramesHead == heldFrames.count {
            heldFrames.removeAll(keepingCapacity: true)
            heldFramesHead = 0
        } else if heldFramesHead > 1024 && heldFramesHead * 2 > heldFrames.count {
            heldFrames.removeFirst(heldFramesHead)
            heldFramesHead = 0
        }
    }

    /// Sends accepted by `send` and not yet taken up by `queue`; the only
    /// IPCClient state touched off the queue, so it has its own lock.
    private let waitingSendsLock = NSLock()
    private var waitingSends = 0
    /// The session whose overflow link failure is queued and not yet done.
    private var overflowFailureQueuedFor: Int?
    /// Mirrors `handshakeIdentity != nil` for admission, which runs off the
    /// queue; written on the queue under `waitingSendsLock`.
    private var liveSessionWhileAdmitting = false
    /// Numbers each authenticated session, so an overflow can be matched to
    /// the session it happened on.
    private(set) var sessionEpoch = 0
    /// Callbacks of sends refused while no session was live, at most
    /// `maxWaitingSends`, delivered by one queued block.
    private var preSessionRefusals: [(IPCClientError) -> Void] = []
    private var preSessionDeliveryQueued = false
    /// Callbacks of sends refused on the live session, at most
    /// `maxWaitingSends`. They always belong to the session live now: they are
    /// taken in the same locked step that ends its admission.
    private var liveSessionRefusals: [(IPCClientError) -> Void] = []
    /// The live session overflowed its waiting limit, so refusals past the cap
    /// may have been dropped on the strength of its ending as a failure.
    private var liveSessionOverflowed = false

    private func setLiveSessionWhileAdmitting(_ live: Bool) {
        waitingSendsLock.lock()
        if live && !liveSessionWhileAdmitting { sessionEpoch += 1 }
        liveSessionWhileAdmitting = live
        waitingSendsLock.unlock()
    }

    /// End admission for the live session and take its refusals and whether
    /// it overflowed, in one locked step: a send refused after this sees no
    /// live session, so nothing can be filed under a session already settled.
    private func endSessionAdmission() -> (refusals: [(IPCClientError) -> Void], overflowed: Bool) {
        waitingSendsLock.lock()
        defer { waitingSendsLock.unlock() }
        liveSessionWhileAdmitting = false
        let refusals = liveSessionRefusals
        liveSessionRefusals.removeAll(keepingCapacity: false)
        let overflowed = liveSessionOverflowed
        liveSessionOverflowed = false
        return (refusals, overflowed)
    }

    /// Record a link failure as queued for `session`, as an overflow on it
    /// would, without queuing one: tests use it to plant a stale mark.
    func noteOverflowFailureQueuedForTesting(session: Int) {
        waitingSendsLock.lock()
        overflowFailureQueuedFor = session
        waitingSendsLock.unlock()
    }

    /// Runs before every send attempt; nil outside fault-scheduling tests.
    var beforeEachSendForTesting: (() -> Void)?

    /// Write as much of `bytes` as the socket takes now. EAGAIN ends the write
    /// without error; any other failure returns its errno. The deadline is
    /// checked before every send attempt, not once per call, so a write that
    /// is delayed part way through never sends past it; the caller then sees
    /// the bytes still held and applies the age bound.
    private func writeNow(_ bytes: Data, notAfter deadline: DispatchTime) -> (written: Int, fatalErrno: Int32?) {
        var written = 0
        while written < bytes.count {
            beforeEachSendForTesting?()
            if DispatchTime.now() >= deadline { return (written, nil) }
            // errno is read inside the closure, right after send: anything run
            // between the call and a later read may overwrite it, and the
            // value decides between holding (EAGAIN) and failing the link.
            let (n, e) = bytes.withUnsafeBytes { ptr -> (Int, Int32) in
                guard let base = ptr.baseAddress else { return (-1, EINVAL) }
                let sent = Darwin.send(self.socketFD, base.advanced(by: written), bytes.count - written, 0)
                return (sent, sent < 0 ? errno : 0)
            }
            if n > 0 {
                written += n
                continue
            }
            if n < 0 && e == EINTR { continue }
            if n < 0 && (e == EAGAIN || e == EWOULDBLOCK) { return (written, nil) }
            return (written, n == 0 ? EPIPE : e)
        }
        return (written, nil)
    }

    private func startOutboundFlush() {
        guard outboundFlushTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(
            deadline: .now() + Self.outboundFlushRetryInterval,
            repeating: Self.outboundFlushRetryInterval
        )
        timer.setEventHandler { [weak self] in
            self?.flushPendingOutbound()
        }
        outboundFlushTimer = timer
        timer.resume()
    }

    private func stopOutboundFlush() {
        outboundFlushTimer?.cancel()
        outboundFlushTimer = nil
    }

    private func flushPendingOutbound() {
        guard socketFD >= 0, !pendingOutbound.isEmpty else {
            stopOutboundFlush()
            return
        }
        // Age is checked before any write: a frame past its bound must never
        // reach the daemon, however fast the socket drains now. Bounded by the
        // oldest frame's age, not by progress, so a reader that drains a
        // trickle cannot keep old signed state in flight.
        guard let deadline = oldestHeldDeadline(), DispatchTime.now() < deadline else {
            failTransport(.sendFailed("send stalled: \(pendingOutbound.count) bytes held"))
            return
        }
        let (written, fatalErrno) = writeNow(pendingOutbound, notAfter: deadline)
        if written > 0 {
            consumeHeld(written)
        }
        if let fatalErrno {
            failTransport(.sendFailed("send() errno=\(fatalErrno)"))
            return
        }
        if pendingOutbound.isEmpty {
            stopOutboundFlush()
        } else if let next = oldestHeldDeadline(), DispatchTime.now() >= next {
            // The write stopped at a deadline: the age bound applies now.
            failTransport(.sendFailed("send stalled: \(pendingOutbound.count) bytes held"))
        }
    }

    /// When the oldest held frame stops being sendable.
    private func oldestHeldDeadline() -> DispatchTime? {
        return heldFrames[safe: heldFramesHead].map { $0.acceptedAt + options.maxHeldFrameAgeSeconds }
    }

    /// Fail an authenticated link from the send side. Held bytes are dropped
    /// with the connection; the transport-closed listener drives the reconnect,
    /// as it does for a peer close.
    /// With a transport-closed listener the link failure is reported once,
    /// there. Without one, every frame lost with the link (each held frame and
    /// the send being processed) is reported to its own caller instead, so a
    /// loss is never silent.
    private func failTransport(_ error: IPCClientError, alsoNotifying current: ((IPCClientError) -> Void)? = nil) {
        CastleWallLog.lifecycle.error("ipc outbound failed; dropping link")
        let hadAuthenticatedSession = handshakeIdentity != nil
        let listener = transportClosedListener
        let callers = callersLostWithSession(hadAuthenticatedSession, current: current)
        resetConnectionState()
        if hadAuthenticatedSession {
            listener?(error)
        }
        for caller in callers { caller(error) }
    }

    /// Who must hear of a session that is ending, besides its listener. With a
    /// listener, the failure is reported once, there, and this session's
    /// refusals are dropped: the listener covers them, and delivering them
    /// later would reach (and tear down) the next session. Without a listener
    /// (cleared during stop), each held frame, each refusal and the send being
    /// processed is told directly. Called before `resetConnectionState`, which
    /// discards the held frames.
    private func callersLostWithSession(
        _ hadAuthenticatedSession: Bool,
        current: ((IPCClientError) -> Void)?
    ) -> [(IPCClientError) -> Void] {
        // Only this session's refusals end with it; any refused while no
        // session was live stay queued for their own delivery.
        // Any failure path reports a failure, which covers an overflow too.
        let refusals = endSessionAdmission().refusals
        guard hadAuthenticatedSession else { return refusals + (current.map { [$0] } ?? []) }
        guard transportClosedListener == nil else { return [] }
        var callers = heldFrames[heldFramesHead...].compactMap { $0.onError }
        callers.append(contentsOf: refusals)
        if let current { callers.append(current) }
        return callers
    }

    /// Map an `IpcMessage` to its JSON-RPC method suffix (the bit after
    /// the namespace). Mirrors the discriminator strings in
    /// `Messages.swift`.
    private static func methodSuffix(for message: IpcMessage) -> String {
        switch message {
        case .statusRequest: return "status_request"
        case .statusResponse: return "status_response"
        case .policyReloadRequest: return "policy_reload_request"
        case .policyReloadResponse: return "policy_reload_response"
        case .decisionRequest: return "decision_request"
        case .decisionResponse: return "decision_response"
        case .auditEmit: return "audit_emit"
        case .auditEmitMetricBatch: return "audit_emit_metric_batch"
        case .auditDrainRequest: return "audit_drain_request"
        case .auditDrainResponse: return "audit_drain_response"
        case .auditDrainAck: return "audit_drain_ack"
        case .unlockNotification: return "unlock_notification"
        case .lockNotification: return "lock_notification"
        case .handshakeChallenge: return "handshake_challenge"
        case .handshakeResponse: return "handshake_response"
        case .manifestSubscribe: return "manifest_subscribe"
        case .manifestUpdated: return "manifest_updated"
        case .armLease: return "arm_lease"
        case .flowDecisionRecorded: return "flow_decision_recorded"
        case .flowPendingApproval: return "flow_pending_approval"
        case .enforcementAvailabilityReport: return "enforcement_availability_report"
        case .enforcementAvailabilityRequest: return "enforcement_availability_request"
        case .enforcementAvailabilityResponse: return "enforcement_availability_response"
        }
    }

    /// Open the UDS connection and perform the Ed25519 challenge-response
    /// handshake. Resolves with the verified peer identity on success.
    public func start() async throws -> HandshakeIdentity {
        guard socketFD == -1 else {
            throw IPCClientError.alreadyStarted
        }

        // Re-resolve the socket path on every attempt so a reconnect after the
        // daemon (re)starts converges on its newly-published path instead of a
        // path frozen at first bootstrap (Finding B).
        let bootstrapPath = options.path
        let path = pathResolver?() ?? bootstrapPath
        if path != bootstrapPath {
            CastleWallLog.lifecycle.notice(
                "ipc start re-resolved socket path: \(path) (bootstrap path was \(bootstrapPath))"
            )
        }
        let fd = try socketConnector(path)
        // A write to a peer that has gone away must return EPIPE, not raise
        // SIGPIPE: the default action terminates the extension before the
        // transport-failure path can run. Set on every fd, injected ones too.
        var noSigPipe: Int32 = 1
        guard Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            let savedErrno = errno
            _ = Darwin.close(fd)
            throw IPCClientError.connectFailed("setsockopt(SO_NOSIGPIPE) failed: errno=\(savedErrno)")
        }
        // Non-blocking on every fd, injected ones too: the age bound is checked
        // before each send attempt, which holds only if a send cannot block.
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0, Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            let savedErrno = errno
            _ = Darwin.close(fd)
            throw IPCClientError.connectFailed("fcntl(O_NONBLOCK) failed: errno=\(savedErrno)")
        }
        socketFD = fd

        return try await withCheckedThrowingContinuation { continuation in
            self.queue.async {
                self.handshakeContinuation = continuation
                self.startHandshakeDeadline()
                self.startReceiving(fd: fd)
                CastleWallLog.lifecycle.info("ipc connection ready; awaiting challenge")
            }
        }
    }

    /// Close the connection and reject any in-flight handshake.
    public func close() {
        queue.async {
            let continuation = self.handshakeContinuation
            self.handshakeContinuation = nil
            let hadAuthenticatedSession = self.handshakeIdentity != nil
            let listener = self.transportClosedListener
            let discarded = self.callersDiscardedByClose()
            self.resetConnectionState()
            // Every report runs after teardown is complete, so a listener or
            // callback that starts new work is never undone by this close.
            if let continuation {
                continuation.resume(throwing: IPCClientError.transportClosed)
            }
            for caller in discarded.preSession { caller(.transportClosed) }
            // A session that overflowed ends as a failure even when closed:
            // refusals past the cap were dropped on the strength of that report,
            // so a close never ends such a session quietly. As in failTransport,
            // the listener is told once; without one, each caller is told.
            if discarded.sessionOverflowed && hadAuthenticatedSession {
                let error = IPCClient.waitingOverflowError(limit: self.options.maxWaitingSends)
                if let listener {
                    listener(error)
                } else {
                    for caller in discarded.session { caller(error) }
                }
                return
            }
            // Otherwise an explicit close reports no link failure, so each frame
            // it discards (held, or a refusal still waiting) is told directly.
            for caller in discarded.session { caller(.transportClosed) }
        }
    }

    /// What an explicit close discards: the session's held frames and refusals,
    /// whether the session overflowed, and refusals made while none was live.
    private func callersDiscardedByClose() -> (
        session: [(IPCClientError) -> Void],
        sessionOverflowed: Bool,
        preSession: [(IPCClientError) -> Void]
    ) {
        let ended = endSessionAdmission()
        waitingSendsLock.lock()
        let preSession = preSessionRefusals
        preSessionRefusals.removeAll(keepingCapacity: false)
        waitingSendsLock.unlock()
        let session = heldFrames[heldFramesHead...].compactMap { $0.onError } + ended.refusals
        return (session, ended.overflowed, preSession)
    }

    // MARK: - Internals

    private static func connectUDS(path: String) throws -> Int32 {
        let pathBytes = Array(path.utf8)
        // sockaddr_un.sun_path is 104 bytes on Darwin.
        let maxPathLen = 104
        guard pathBytes.count + 1 <= maxPathLen else {
            CastleWallLog.lifecycle.error(
                "ipc socket path too long; path_length=\(pathBytes.count) max=\(maxPathLen - 1)"
            )
            throw IPCClientError.socketPathTooLong(maxBytes: maxPathLen - 1, actual: pathBytes.count)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw IPCClientError.connectFailed("socket() failed: errno=\(errno)")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        // Copy bytes into sun_path. sun_path is a tuple of CChar; bind it to a buffer pointer.
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            for (i, byte) in pathBytes.enumerated() {
                rawBuffer[i] = byte
            }
            rawBuffer[pathBytes.count] = 0
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let connectResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                Darwin.connect(fd, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            let savedErrno = errno
            _ = Darwin.close(fd)
            throw IPCClientError.connectFailed("connect() failed: errno=\(savedErrno)")
        }

        // Set O_NONBLOCK so receive integrates with DispatchSource.
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        return fd
    }

    private func startHandshakeDeadline() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + options.handshakeTimeoutSeconds)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            CastleWallLog.lifecycle.error("ipc handshake timed out")
            self.failHandshake(IPCClientError.handshakeTimeout)
        }
        timer.resume()
        handshakeDeadline = timer
    }

    private func cancelHandshakeDeadline() {
        handshakeDeadline?.cancel()
        handshakeDeadline = nil
    }

    private func startReceiving(fd: Int32) {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            self.drainSocket(fd: fd)
        }
        source.setCancelHandler { [fd] in
            _ = Darwin.close(fd)
        }
        source.resume()
        receiveSource = source
    }

    private func drainSocket(fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = buffer.withUnsafeMutableBufferPointer { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return Darwin.recv(fd, base, ptr.count, 0)
            }
            if n > 0 {
                inbound.append(contentsOf: buffer.prefix(n))
                drainFrames()
                continue
            }
            if n == 0 {
                CastleWallLog.lifecycle.notice("ipc peer closed")
                failHandshake(IPCClientError.transportClosed)
                return
            }
            // n < 0
            let e = errno
            if e == EAGAIN || e == EWOULDBLOCK {
                return
            }
            if e == EINTR {
                continue
            }
            CastleWallLog.lifecycle.error("ipc recv error: errno=\(e)")
            failHandshake(IPCClientError.transportClosed)
            return
        }
    }

    private func drainFrames() {
        while !inbound.isEmpty {
            let step = Framing.parseFrame(inbound)
            switch step {
            case .complete(let body, let consumed):
                inbound.removeSubrange(0..<consumed)
                handleFrame(body)
            case .needMore:
                return
            case .error(let reason):
                failHandshake(IPCClientError.framingError(reason))
                return
            }
        }
    }

    private func handleFrame(_ body: String) {
        guard let bodyData = body.data(using: .utf8) else {
            failHandshake(IPCClientError.envelopeMalformed("non-utf8 frame body"))
            return
        }
        let envelope: MessageEnvelope
        do {
            envelope = try JSONDecoder().decode(MessageEnvelope.self, from: bodyData)
        } catch {
            failHandshake(IPCClientError.envelopeMalformed("\(error)"))
            return
        }

        switch envelope.params {
        case .handshakeChallenge(let nonceB64url):
            handleHandshakeChallenge(nonceB64url: nonceB64url)
        case .handshakeResponse:
            handleHandshakeResponse(envelope.params)
        default:
            // Post-handshake routing. Before the handshake completes,
            // any non-challenge frame is a protocol error and rejected.
            if handshakeIdentity == nil {
                CastleWallLog.ipc.notice(
                    "received non-handshake frame before handshake complete; dropping"
                )
                return
            }
            if let listener = messageListener {
                listener(envelope.params)
            } else {
                CastleWallLog.ipc.notice(
                    "received post-handshake frame with no listener registered; dropping"
                )
            }
        }
    }

    private func handleHandshakeChallenge(nonceB64url: String) {
        guard handshakeIdentity == nil else {
            CastleWallLog.auth.notice("duplicate handshake challenge after authentication; dropping")
            return
        }
        do {
            let nonce = try Base64URL.decode(nonceB64url)
            guard nonce.count == CastleWallConstants.challengeNonceBytes else {
                failHandshake(IPCClientError.handshakeRejected(
                    "invalid challenge nonce length: expected \(CastleWallConstants.challengeNonceBytes), got \(nonce.count)"
                ))
                return
            }
            pendingChallengeNonce = nonce
            CastleWallLog.auth.info("handshake challenge received; awaiting signed response")
        } catch {
            failHandshake(IPCClientError.handshakeRejected("invalid challenge nonce: \(error)"))
        }
    }

    private func handleHandshakeResponse(_ response: IpcMessage) {
        guard handshakeIdentity == nil else {
            CastleWallLog.auth.notice("duplicate handshake response after authentication; dropping")
            return
        }
        guard let nonce = pendingChallengeNonce else {
            failHandshake(IPCClientError.handshakeRejected("handshake response before challenge"))
            return
        }
        do {
            let identity = try Auth.verifyHandshakeResponse(
                response,
                expectedNonce: nonce,
                pinnedPublicKey: pinnedPublicKey
            )
            pendingChallengeNonce = nil
            completeHandshake(identity)
        } catch {
            failHandshake(IPCClientError.handshakeRejected("invalid handshake response: \(error)"))
        }
    }

    private func completeHandshake(_ identity: HandshakeIdentity) {
        cancelHandshakeDeadline()
        // The admission flag goes live first, so no send admitted after the
        // session is visible can be labeled as sent before it.
        setLiveSessionWhileAdmitting(true)
        handshakeIdentity = identity
        CastleWallLog.auth.notice(
            "handshake complete; fortress=\(identity.fortressId) signingKeyId=\(identity.signingKeyId)"
        )
        if let cont = handshakeContinuation {
            handshakeContinuation = nil
            cont.resume(returning: identity)
        }
    }

    private func failHandshake(_ error: Error) {
        let normalizedError = normalizeError(error)
        logHandshakeFailure(normalizedError)
        let continuation = handshakeContinuation
        let hadAuthenticatedSession = handshakeIdentity != nil
        handshakeContinuation = nil
        // A receive-side failure ends a session exactly as a send-side one does.
        let callers = callersLostWithSession(hadAuthenticatedSession, current: nil)
        resetConnectionState()
        if let continuation {
            continuation.resume(throwing: normalizedError)
            return
        }
        if hadAuthenticatedSession {
            transportClosedListener?(normalizedError)
        }
        for caller in callers { caller(normalizedError) }
    }

    private func resetConnectionState() {
        cancelHandshakeDeadline()
        pendingChallengeNonce = nil
        handshakeIdentity = nil
        setLiveSessionWhileAdmitting(false)
        inbound.removeAll(keepingCapacity: false)
        stopOutboundFlush()
        pendingOutbound.removeAll(keepingCapacity: false)
        heldFrames.removeAll(keepingCapacity: false)
        heldFramesHead = 0
        let source = receiveSource
        receiveSource = nil
        if let source {
            source.cancel()
        } else if socketFD != -1 {
            _ = Darwin.close(socketFD)
        }
        socketFD = -1
    }

    private func normalizeError(_ error: Error) -> IPCClientError {
        if let ipcError = error as? IPCClientError {
            return ipcError
        }
        return .sendFailed(String(describing: error))
    }

    private func logHandshakeFailure(_ error: IPCClientError) {
        switch error {
        case .alreadyStarted:
            CastleWallLog.auth.error("handshake failed: alreadyStarted")
        case .notStarted:
            CastleWallLog.auth.error("handshake failed: notStarted")
        case .transportClosed:
            CastleWallLog.auth.error("handshake failed: transportClosed")
        case .connectFailed(let reason):
            CastleWallLog.auth.error("handshake failed: connectFailed reason=\(reason)")
        case .framingError(let reason):
            CastleWallLog.auth.error("handshake failed: framingError reason=\(reason)")
        case .envelopeMalformed(let reason):
            CastleWallLog.auth.error("handshake failed: envelopeMalformed reason=\(reason)")
        case .handshakeTimeout:
            CastleWallLog.auth.error("handshake failed: handshakeTimeout")
        case .handshakeRejected(let reason):
            CastleWallLog.auth.error("handshake failed: handshakeRejected reason=\(reason)")
        case .socketPathTooLong(let maxBytes, let actual):
            CastleWallLog.auth.error(
                "handshake failed: socketPathTooLong actual=\(actual) max=\(maxBytes)"
            )
        case .sendFailed(let reason):
            CastleWallLog.auth.error("handshake failed: sendFailed reason=\(reason)")
        case .sendBeforeHandshake:
            CastleWallLog.auth.error("handshake failed: sendBeforeHandshake")
        }
    }

}

private extension Array {
    subscript(safe index: Int) -> Element? {
        return indices.contains(index) ? self[index] : nil
    }
}
