//
// ExtensionDispatcher.swift
//
// Bridge between the NEFilter decision substrate and the IPC bridge.
//
// Phase 1 (Alpha-1 + Alpha-2) shipped the pure substrate:
//   - FlowEvaluatorEngine (manifest + cache + verdict)
//   - IPCBridgeNotifications (builders for outbound + appliers for inbound)
//   - IPCClient (UDS connect + handshake; foundation-scope ack)
// but nothing wired the two ends together. Phase 2 (this build) is that
// wiring: a dispatcher that owns the IPCClient lifecycle, subscribes to
// manifest_updated frames, and emits flow_decision_recorded /
// flow_pending_approval for every verdict the FilterProvider produces.
//
// Lifecycle:
//   - `start()`: open the IPC connection, complete the handshake, register
//     a post-handshake message listener that routes inbound frames through
//     `IPCBridgeNotifications.applyManifestUpdated(...)`, then send a
//     `manifest_subscribe` request so the server pushes the initial
//     snapshot.
//   - `notifyVerdict(_, for:)`: called by the FilterProvider from
//     `handleNewFlow(_:)` after each verdict. Builds the matching outbound
//     IpcMessage and writes it via the IPCClient. Fire-and-forget; errors
//     are logged but do not block the verdict path.
//   - `stop()`: close the IPC connection and release the listener.
//
// Thread safety: the dispatcher hands work to the IPCClient's internal
// queue for sends, and the listener callback runs on that queue. The
// FilterProvider's verdict path calls `notifyVerdict` directly from the
// NEFilterDataProvider callback queue; the call is fire-and-forget so it
// does NOT block the framework callback on send completion.
//
// Castle-walking: emission is observation-side, not decision-side. The
// verdict has already been returned to the framework by the time the IPC
// notification fires; a slow/broken IPC transport NEVER delays a verdict.
// This preserves the <10ms-p99-on-allowed-traffic invariant even when the
// server is unreachable.
//

import Foundation
import CastleWallIPC

/// Bridges the FlowEvaluatorEngine + FilterProvider to the IPCClient.
public final class ExtensionDispatcher {

    /// Closure type the IPC client returns on send failures.
    public typealias SendErrorHandler = (IPCClientError) -> Void

    public enum ConnectionState: Equatable {
        case disconnected
        case handshaking
        case connected
        case retrying
        case deadChannel

        /// Published in the drop probes; must equal `String(describing:)` of the case.
        var token: StaticString {
            switch self {
            case .disconnected: return "disconnected"
            case .handshaking: return "handshaking"
            case .connected: return "connected"
            case .retrying: return "retrying"
            case .deadChannel: return "deadChannel"
            }
        }
    }

    /// Why an enforcement availability report was emitted. Published in the
    /// drop probes, so each case renders as a source literal (`token`); a new
    /// trigger is a new case here, reviewed with the pins in
    /// `server/test/structure/castle-wall-diagnostic-log-privacy.test.ts`.
    enum AvailabilityReportTrigger {
        case stop
        case flowDecision
        case armLease
        case manifestApplied
        case connected
        case timer

        var token: StaticString {
            switch self {
            case .stop: return "stop"
            case .flowDecision: return "flow-decision"
            case .armLease: return "arm-lease"
            case .manifestApplied: return "manifest-applied"
            case .connected: return "connected"
            case .timer: return "timer"
            }
        }
    }

    /// Which path started a handshake attempt; published like `AvailabilityReportTrigger`.
    enum StartTrigger {
        case initial
        case retry

        var token: StaticString {
            switch self {
            case .initial: return "initial"
            case .retry: return "retry"
            }
        }
    }

    /// Why a reconnect was scheduled; published like `AvailabilityReportTrigger`.
    enum ReconnectReason: Equatable {
        case lazyRebind(verdictWhile: ConnectionState)
        case startFailure(StartTrigger)
        case transportDropped

        var token: StaticString {
            switch self {
            case .lazyRebind(.disconnected): return "lazy-rebind (verdict-while-disconnected)"
            case .lazyRebind(.handshaking): return "lazy-rebind (verdict-while-handshaking)"
            case .lazyRebind(.connected): return "lazy-rebind (verdict-while-connected)"
            case .lazyRebind(.retrying): return "lazy-rebind (verdict-while-retrying)"
            case .lazyRebind(.deadChannel): return "lazy-rebind (verdict-while-deadChannel)"
            case .startFailure(.initial): return "start failure (initial)"
            case .startFailure(.retry): return "start failure (retry)"
            case .transportDropped: return "transport dropped"
            }
        }
    }

    public struct BindingState: Equatable {
        public let connected: Bool
        public let manifestReceived: Bool
        public let armLeaseReceived: Bool

        public var bound: Bool {
            connected && manifestReceived && armLeaseReceived
        }
    }

    private let engine: FlowEvaluatorEngine
    private let ipcClient: IPCClient
    private let manifestStore: ManifestStore
    private let flowCache: FlowCache
    private let sendErrorHandler: SendErrorHandler
    private let auditProducerSigner: AuditProducerSigning?
    private let auditProducerChain: AuditProducerChain

    private let stateQueue = DispatchQueue(
        label: "ai.sanctuaryprotocol.castle-wall.extension-dispatcher.state"
    )
    private var connectionStateValue: ConnectionState = .disconnected
    private var retryDelaySeconds: TimeInterval = 1.0
    private var retryTimer: DispatchSourceTimer?
    private var listenersInstalled = false
    private var isStopping = false
    private var verdictsDroppedDeadChannel = 0
    private var lastVerdictDropLogAt = Date.distantPast
    private var manifestReceived = false
    private var armLeaseReceived = false
    /// Monotonic floor for arm-lease `updated_at` (O-02): a frame whose stamp
    /// is not strictly newer than this is a replay and is rejected. Reset
    /// wherever `armLeaseReceived` resets, so each connection starts a fresh
    /// connection-scoped replay window. CROSS-connection replay is bounded by
    /// the verifier's 300s max-age window plus the daemon socket's 0o600
    /// owner-only mode — NOT by the handshake: the handshake nonce is
    /// daemon-self-signed (the extension issues no challenge), so reaching a
    /// new connection does not itself prove fortress-key possession. The
    /// daemon-impersonation replay residual inside that window is tracked in
    /// the private defect register.
    private var lastAcceptedLeaseUpdatedAt: Date?
    private var providerUnboundAuditSent = false
    private var connectedFortressId: String?
    private var unboundTimer: DispatchSourceTimer?
    private var availabilityReportTimer: DispatchSourceTimer?
    /// When the last flow-triggered availability report was claimed. Guarded by `stateQueue`.
    private var lastFlowDecisionAvailabilityReport: DispatchTime?
    /// True once `start()` has been invoked at least once. Gates the
    /// lazy-reconnect path in `notifyVerdict`: a dispatcher that has never
    /// been started (the pristine `.disconnected` state used by unit tests
    /// and by a not-yet-bootstrapped provider) must NOT spin up a connection
    /// attempt from the verdict callback; it only retries a channel that was
    /// previously brought up and has since degraded.
    private var hasEverStarted = false
    #if DEBUG
    /// Test seam (Slice-M layer-1 starvation regression). Counts how many times
    /// a reconnect has actually been scheduled. The starvation livelock
    /// (`612f8d99`) reset the pending retry timer on EVERY dropped verdict; the
    /// `retryTimer == nil` guard in `maybeLazyReconnect` means steady verdict
    /// traffic while a retry is already pending must NOT grow this count.
    /// Compiled out of the signed `-c release` sysext; present only under the
    /// debug `swift test` build. Read via `reconnectScheduledCount`.
    private var reconnectScheduledCountValue = 0
    internal var reconnectScheduledCount: Int {
        stateQueue.sync { reconnectScheduledCountValue }
    }
    #endif
    /// Greppable prefix for the Slice-M audit-emission drop-path probes.
    /// The signed-host engage drill runs
    /// `log stream --predicate 'process == "CastleWallExtension"'` and greps
    /// this prefix to learn EXACTLY which of the three drop paths fired when
    /// no per-flow `producer_signed` audit entry reaches the daemon consumer.
    /// Never log key material, signatures, or raw destination payloads here.
    private static let auditDropLogPrefix = "[slice-m-audit-drop]"

    private static let initialRetryDelaySeconds: TimeInterval = 1.0
    private static let maxRetryDelaySeconds: TimeInterval = 30.0
    private static let retryJitterPercent: Double = 0.15
    private static let unboundAuditDelaySeconds: TimeInterval = 5.0
    private static let availabilityReportIntervalSeconds: TimeInterval = 5.0
    /// Minimum spacing of flow-triggered availability reports. Outbound
    /// availability reports must not scale with flow volume; the timer above
    /// reports every 5 s and the daemon's freshness window is 30 s (must stay
    /// above both; see `DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS` in
    /// `server/src/castle-wall/runtime/enforcement-availability.ts`), so one a
    /// second loses no freshness. Pinned by
    /// `server/test/structure/castle-wall-availability-report-cadence.test.ts`.
    static let flowDecisionAvailabilityReportMinIntervalSeconds: TimeInterval = 1.0

    public init(
        engine: FlowEvaluatorEngine,
        ipcClient: IPCClient,
        auditProducerSigner: AuditProducerSigning? = XpcAuditProducerSigner(),
        auditProducerChain: AuditProducerChain = AuditProducerChain(),
        sendErrorHandler: @escaping SendErrorHandler = ExtensionDispatcher.defaultSendErrorHandler
    ) {
        self.engine = engine
        self.ipcClient = ipcClient
        self.manifestStore = engine.manifestStore
        self.flowCache = engine.flowCache
        self.auditProducerSigner = auditProducerSigner
        self.auditProducerChain = auditProducerChain
        self.sendErrorHandler = sendErrorHandler
    }

    /// Default send-error handler logs to the IPC subsystem and swallows
    /// the error. The verdict path must NEVER block on IPC liveness.
    public static let defaultSendErrorHandler: SendErrorHandler = { error in
        switch error {
        case .sendBeforeHandshake:
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: sendBeforeHandshake")
        case .transportClosed:
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: transportClosed")
        case .sendFailed(let reason):
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: sendFailed reason_class=\(ExtensionDispatcher.publicText(ExtensionDispatcher.sendFailureClass(reason)), privacy: .public) reason=\(reason)")
        case .notStarted:
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: notStarted")
        case .alreadyStarted:
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: alreadyStarted")
        case .connectFailed(let reason):
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: connectFailed reason=\(reason)")
        case .framingError(let reason):
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: framingError reason=\(reason)")
        case .envelopeMalformed(let reason):
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: envelopeMalformed reason=\(reason)")
        case .handshakeTimeout:
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: handshakeTimeout")
        case .handshakeRejected(let reason):
            CastleWallLog.ipc.notice("ExtensionDispatcher send failed: handshakeRejected reason=\(reason)")
        case .socketPathTooLong(let maxBytes, let actual):
            CastleWallLog.ipc.notice(
                "ExtensionDispatcher send failed: socketPathTooLong actual=\(actual) max=\(maxBytes)"
            )
        }
    }

    // MARK: - Lifecycle

    /// Complete the IPC handshake, register the inbound listener, and
    /// send the initial `manifest_subscribe` request. Returns once the
    /// handshake attempt has completed.
    @discardableResult
    public func start() async -> Bool {
        _ = IPCBridgeNotifications.recoverPersistedManifest(
            store: manifestStore,
            cache: flowCache,
            pinnedPublicKey: ipcClient.pinnedPublicKeyBytes,
            engine: engine
        )

        stateQueue.sync {
            isStopping = false
            hasEverStarted = true
        }
        installClientListenersIfNeeded()

        return await attemptStartAndSubscribe(trigger: .initial)
    }

    /// True once `start()` has completed the handshake successfully.
    public var isStarted: Bool {
        return connectionState == .connected
    }

    public var connectionState: ConnectionState {
        return stateQueue.sync { connectionStateValue }
    }

    public var bindingState: BindingState {
        return stateQueue.sync {
            BindingState(
                connected: connectionStateValue == .connected,
                manifestReceived: manifestReceived,
                armLeaseReceived: armLeaseReceived
            )
        }
    }

    /// Close the underlying IPC client. Idempotent.
    public func stop() {
        emitAvailabilityReport(trigger: .stop, providerBoundOverride: false)
        stateQueue.sync {
            isStopping = true
            retryTimer?.cancel()
            retryTimer = nil
            unboundTimer?.cancel()
            unboundTimer = nil
            availabilityReportTimer?.cancel()
            availabilityReportTimer = nil
            connectionStateValue = .disconnected
            retryDelaySeconds = Self.initialRetryDelaySeconds
            manifestReceived = false
            armLeaseReceived = false
            lastAcceptedLeaseUpdatedAt = nil
            connectedFortressId = nil
        }
        ipcClient.setTransportClosedListener(nil)
        ipcClient.setMessageListener(nil)
        ipcClient.close()
    }

    // MARK: - Outbound (called from FilterProvider verdict path)

    /// Fire-and-forget notification after a verdict has been returned.
    /// The flow descriptor + outcome together build either a
    /// `flow_decision_recorded` (allow / drop) or a
    /// `flow_pending_approval` (uncertain). The verdict has already been
    /// returned to NEFilterDataProvider by the time this fires, so a
    /// slow IPC channel never delays the framework decision.
    public func notifyVerdict(
        _ outcome: EvaluationOutcome,
        for flow: FilterFlowDescriptor
    ) {
        let state = connectionState
        guard state == .connected else {
            // DROP-PATH 2 (disconnected-dispatcher). The audit-reporting
            // channel is not connected, so the per-flow verdict cannot be
            // emitted. Log the ACTUAL connection-state discriminator so the
            // drill can tell a genuinely-down channel apart from a not-yet-
            // bound one. Then attempt a lazy (re)connect so a verdict that
            // fires after the daemon comes up rebinds the channel instead of
            // dropping forever (the leading 06-26/06-28 hypothesis: the
            // extension activated before the audit channel existed and never
            // rebound). The current verdict is still dropped (fail-closed,
            // never blocks the framework callback); the NEXT verdict after a
            // successful rebind emits normally.
            CastleWallLog.lifecycle.error(
                "\(Self.auditDropLogPrefix) path=disconnected-dispatcher connection_state=\(Self.publicText(state.token), privacy: .public) outcome=\(Self.outcomeLabel(outcome)) decision: dropping per-flow audit emission, attempting lazy rebind"
            )
            recordDroppedVerdict(state: state)
            maybeLazyReconnect(verdictWhile: state)
            return
        }
        maybeEmitProviderUnboundAudit(trigger: "verdict")

        switch outcome {
        case .allow, .drop:
            guard let auditProducerSigner else {
                // DROP-PATH 1 (nil-signer / nil-dispatcher). In production the
                // FilterProvider ALWAYS constructs the dispatcher with a real
                // `XpcAuditProducerSigner`, so this branch firing means the
                // signer was never assigned. A pinned-key consumer must reject
                // unsigned enforcement evidence, so we DROP rather than fall
                // back to an unsigned emit (hard security invariant). The
                CastleWallLog.lifecycle.error(
                    "\(Self.auditDropLogPrefix) path=nil-signer reason=audit-producer-signer-not-assigned outcome=\(Self.outcomeLabel(outcome)) decision: dropping per-flow audit emission (no unsigned fallback)"
                )
                return
            }
            let enforcement = availabilitySnapshotForCurrentState()
            auditProducerChain.buildSignedFlowDecision(
                outcome: outcome,
                flow: flow,
                enforcement: enforcement,
                signer: auditProducerSigner
            ) { [weak self] result in
                guard let self else { return }
                switch result {
                case .success(let message):
                    self.ipcClient.send(message, onError: self.handleSendError)
                case .failure(let error):
                    // DROP-PATH 3 (audit-producer signing failure). The XPC
                    // call to the root helper's audit-producer Mach service
                    // failed (helper unreachable, key not yet provisioned, or
                    // the sign call errored). Dropping on a GENUINE signing
                    // failure is CORRECT fail-closed behavior: a pinned-key
                    // consumer must reject unsigned evidence, so we never
                    // synthesize an unsigned emit. The fix is to make signing
                    // SUCCEED, not to bypass it; now the drop is LOGGED with
                    // the underlying error so the drill sees this path fire.
                    CastleWallLog.lifecycle.error(
                        "\(Self.auditDropLogPrefix) path=signing-failure reason_class=\(Self.publicText(Self.signingErrorClass(error)), privacy: .public) reason=\(Self.signingErrorLabel(error)) outcome=\(Self.outcomeLabel(outcome)) decision: dropping per-flow audit emission (fail-closed, no unsigned fallback)"
                    )
                }
            }
            if claimFlowDecisionAvailabilityReport() {
                emitAvailabilityReport(trigger: .flowDecision)
            }
        case .uncertain:
            let message = IPCBridgeNotifications.buildFlowPendingApproval(flow: flow)
            ipcClient.send(message, onError: handleSendError)
        }
    }

    /// Human-readable outcome label for the drop-path probes. Carries only
    /// the verdict class (allow / drop / uncertain) and the matched-rule id,
    /// never destination payloads or key material.
    private static func outcomeLabel(_ outcome: EvaluationOutcome) -> String {
        switch outcome {
        case .allow(let ruleId):
            return "allow rule_id=\(ruleId)"
        case .drop(let ruleId):
            return "drop rule_id=\(ruleId ?? "none")"
        case .uncertain:
            return "uncertain"
        }
    }

    /// Compact, key-material-free label for an audit-producer signing error,
    /// so the drill can distinguish "helper unreachable" from "empty
    /// signature" from "canonicalization failed" without dumping a payload.
    /// It can still carry free-form detail (XPC and file-error text that may
    /// name a path), so call sites log it redacted (the default) and
    /// publish only `signingErrorClass` beside it.
    // Public diagnostic tokens. Unified logging redacts a dynamic string to
    // `<private>` by default, which on a production host erased the one field
    // each drop probe exists to carry. Every value these probes publish goes
    // through `publicText`, whose parameter is a `StaticString`: the compiler
    // accepts only a source literal there, so no associated detail, received
    // bytes, path or rule id can reach a published field. The full labels stay
    // redacted beside them, and `outcomeLabel` (matched rule id) stays redacted
    // (MUST-NEVER 7). Must match the pins in
    // `server/test/structure/castle-wall-diagnostic-log-privacy.test.ts`.
    static func publicText(_ token: StaticString) -> String {
        return token.description
    }

    /// Class of an audit-producer signing error.
    static func signingErrorClass(_ error: AuditProducerSigningError) -> StaticString {
        switch error {
        case .unsupportedOutcome: return "unsupported-outcome"
        case .canonicalizationFailed: return "canonicalization-failed"
        case .signerUnavailable(let detail): return signerUnavailableClass(detail)
        case .emptySignature: return "empty-signature"
        case .statePersistenceFailed(let detail): return statePersistenceClass(detail)
        case .chainAdvancedBeforeSignReply: return "chain-advanced-before-sign-reply"
        case .signingQueueFull: return "signing-queue-full"
        }
    }

    /// Prefix class of a signer-unavailable detail. Each prefix must match the
    /// literal that produces it in `AuditProducerSigning.swift`
    /// (`AuditProducerChain.runPreparedSigningJob`, `XpcAuditProducerSigner`)
    /// or the helper's fixed replies in `CastleWallSigner/SignerService.swift`.
    static func signerUnavailableClass(_ detail: String) -> StaticString {
        let classes: [(prefix: String, token: StaticString)] = [
            ("audit-producer sign reply did not arrive within", "signer-unavailable/chain-watchdog-timeout"),
            ("audit producer sign call timed out", "signer-unavailable/xpc-deadline"),
            ("audit producer helper unreachable", "signer-unavailable/helper-unreachable"),
            ("audit producer helper proxy unavailable", "signer-unavailable/proxy-unavailable"),
            ("empty payload", "signer-unavailable/helper-empty-payload"),
            ("sign failed", "signer-unavailable/helper-sign-failed"),
        ]
        return classes.first { detail.hasPrefix($0.prefix) }?.token ?? "signer-unavailable/other"
    }

    /// Prefix class of a state-persistence detail. Each prefix must match the
    /// literal that produces it in `AuditProducerChain` in
    /// `AuditProducerSigning.swift`.
    static func statePersistenceClass(_ detail: String) -> StaticString {
        let classes: [(prefix: String, token: StaticString)] = [
            ("audit producer chain state could not be loaded", "state-persistence-failed/load"),
            ("audit producer chain state could not be saved", "state-persistence-failed/save"),
            ("audit producer chain state conflicts with in-memory cursor", "state-persistence-failed/conflict"),
        ]
        return classes.first { detail.hasPrefix($0.prefix) }?.token ?? "state-persistence-failed/other"
    }

    /// Prefix class of a `sendFailed` reason. An errno is published only when
    /// the whole remainder parses as one of the named values below. Prefixes
    /// must match `IPCClient` in `CastleWallIPC/IPCClient.swift`.
    static func sendFailureClass(_ reason: String) -> StaticString {
        let errnoPrefix = "send() errno="
        if reason.hasPrefix(errnoPrefix) {
            let named: [(code: Int32, token: StaticString)] = [
                (EAGAIN, "send-errno/EAGAIN"),
                (EPIPE, "send-errno/EPIPE"),
                (ECONNRESET, "send-errno/ECONNRESET"),
                (ENOBUFS, "send-errno/ENOBUFS"),
                (ENOTCONN, "send-errno/ENOTCONN"),
                (EMSGSIZE, "send-errno/EMSGSIZE"),
                (EBADF, "send-errno/EBADF"),
            ]
            // Only the digits right after the prefix name the errno, so a
            // producer that appends text after the number still classes.
            let code = Int32(reason.dropFirst(errnoPrefix.count).prefix { ("0"..."9").contains($0) })
            return named.first { $0.code == code }?.token ?? "send-errno/other"
        }
        if reason.hasPrefix("short write:") { return "short-write" }
        if reason.hasPrefix("envelope body is not valid utf-8") { return "envelope-not-utf8" }
        if reason.hasPrefix("send queue full:") { return "send-queue-full" }
        if reason.hasPrefix("send stalled:") { return "send-stalled" }
        if reason.hasPrefix("no transport-closed listener registered") { return "no-transport-listener" }
        return "other"
    }

    /// Case name of an IPC client error, never its associated text (framing
    /// and decoding errors can echo received bytes). A send failure's own
    /// class is published on the send-failure probe.
    static func ipcErrorClass(_ error: IPCClientError) -> StaticString {
        switch error {
        case .alreadyStarted: return "alreadyStarted"
        case .notStarted: return "notStarted"
        case .transportClosed: return "transportClosed"
        case .connectFailed: return "connectFailed"
        case .framingError: return "framingError"
        case .envelopeMalformed: return "envelopeMalformed"
        case .handshakeTimeout: return "handshakeTimeout"
        case .handshakeRejected: return "handshakeRejected"
        case .socketPathTooLong: return "socketPathTooLong"
        case .sendFailed: return "sendFailed"
        case .sendBeforeHandshake: return "sendBeforeHandshake"
        }
    }

    private static func signingErrorLabel(_ error: AuditProducerSigningError) -> String {
        switch error {
        case .unsupportedOutcome:
            return "unsupported-outcome"
        case .canonicalizationFailed:
            return "canonicalization-failed"
        case .signerUnavailable(let detail):
            return "signer-unavailable(\(detail))"
        case .emptySignature:
            return "empty-signature"
        case .statePersistenceFailed(let detail):
            return "state-persistence-failed(\(detail))"
        case .chainAdvancedBeforeSignReply:
            return "chain-advanced-before-sign-reply"
        case .signingQueueFull(let maxQueued, let droppedCount):
            return "signing-queue-full(max_queued=\(maxQueued),dropped_count=\(droppedCount))"
        }
    }

    /// If the channel was previously brought up (`start()` has run) but is now
    /// degraded (`retrying` / `deadChannel`), kick a reconnect attempt so a
    /// verdict that arrives after the daemon comes up rebinds the audit
    /// channel rather than dropping forever. Never fires from the pristine
    /// `.disconnected` state (a never-started dispatcher), so unit tests that
    /// drive `notifyVerdict` without `start()` keep their `.disconnected`
    /// invariant, and a not-yet-bootstrapped provider does not race its own
    /// bootstrap. The reconnect-kick is suppressed while a retry timer is
    /// already pending, so steady verdict traffic cannot starve the scheduled
    /// attempt; `attemptStartAndSubscribe` guards on `socketFD`/`isStopping`.
    private func maybeLazyReconnect(verdictWhile state: ConnectionState) {
        let shouldReconnect: Bool = stateQueue.sync {
            guard hasEverStarted, !isStopping else { return false }
            switch connectionStateValue {
            case .deadChannel, .retrying:
                // Kick a reconnect ONLY when none is already scheduled. A verdict
                // is live demand for the audit channel, but resetting an in-flight
                // retry timer on every verdict STARVES the reconnect under load:
                // an armed wall sees constant traffic, so the timer is cancelled
                // and rescheduled faster than its delay can ever elapse and
                // `attemptStartAndSubscribe` never runs (drill 2026-06-29: 0
                // producer-signed entries, "reconnect scheduled" spam, zero
                // "connected"/"start failed" across 2h). When a retry timer is
                // already pending we let it fire; only a timerless degraded state
                // (e.g. a fresh transport close) collapses the backoff and kicks
                // a fresh attempt.
                guard retryTimer == nil else { return false }
                retryDelaySeconds = Self.initialRetryDelaySeconds
                return true
            case .disconnected, .handshaking, .connected:
                // `.disconnected` here means never-started or cleanly stopped;
                // `.handshaking` means an attempt is already in flight;
                // `.connected` is handled by the caller's happy path.
                return false
            }
        }
        guard shouldReconnect else { return }
        let reason = ReconnectReason.lazyRebind(verdictWhile: state)
        CastleWallLog.lifecycle.notice(
            "\(Self.auditDropLogPrefix) lazy-rebind requested; reason=verdict-while-\(String(describing: state))"
        )
        scheduleReconnect(reason: reason)
    }

    // MARK: - Inbound (called by the IPCClient listener)

    /// Handle a post-handshake inbound message. Public so tests can drive
    /// it directly without exercising the IPC client.
    public func handleInbound(_ message: IpcMessage) {
        switch message {
        case .armLease(let body):
            // O-02: the lease is verified against the pinned fortress key and
            // its `updated_at` is CONSUMED (strict monotonic + bounded age)
            // BEFORE the engine sees it. This must reject, not warn: an
            // unsigned or replayed stale lease would otherwise re-anchor the
            // dead-man deadline to local now() on every delivery, so a
            // captured old "armed" frame could extend the wall's lease
            // forever and a forged "revoked"/"disarmed" frame could flip its
            // posture — with no key possession at all. A rejected lease
            // leaves the lease state, `armLeaseReceived`, and the flow cache
            // untouched (mirroring the rejected-manifest path: a push that
            // never applied must not mark the provider bound).
            let lastAccepted = stateQueue.sync { lastAcceptedLeaseUpdatedAt }
            let acceptedUpdatedAt: Date
            do {
                acceptedUpdatedAt = try SignedArmLeaseVerifier.verify(
                    body,
                    pinnedPublicKey: ipcClient.pinnedPublicKeyBytes,
                    lastAcceptedUpdatedAt: lastAccepted
                )
            } catch {
                CastleWallLog.ipc.error(
                    "arm_lease rejected: \(SignedArmLeaseVerifier.rejectLabel(error)); lease state unchanged (fail closed)"
                )
                return
            }
            engine.armLease.update(
                ArmLeaseUpdate(
                    armed: body.armed,
                    revoked: body.revoked,
                    ttlSeconds: body.ttlSeconds,
                    heartbeatIntervalSeconds: body.heartbeatIntervalSeconds
                )
            )
            stateQueue.sync {
                lastAcceptedLeaseUpdatedAt = acceptedUpdatedAt
                armLeaseReceived = true
                cancelUnboundTimerIfBoundLocked()
            }
            flowCache.clear()
            emitAvailabilityReport(trigger: .armLease)
        case .manifestUpdated:
            // Apply via the existing helper to keep store + cache invariants paired.
            let applied = IPCBridgeNotifications.applyManifestUpdated(
                message: message,
                store: manifestStore,
                cache: flowCache,
                pinnedPublicKey: ipcClient.pinnedPublicKeyBytes,
                engine: engine
            )
            // S5-0 HIGH-2 observability (2026-07-14): a REJECTED manifest
            // (verifier throw -> `applyManifestUpdated` returns nil, prior
            // policy kept) must NOT be marked as received. Marking it would let
            // `isProviderBound` (connected && manifestReceived && armLeaseReceived)
            // report bound on the strength of a policy push that never applied.
            // Only a successfully-applied snapshot advances the flag.
            //
            // DEBT (non-blocking follow-up, deferred to keep this fail-closed and
            // minimal): also emit a distinct operator-facing `manifest_rejected`
            // IPC nack back to the control plane so a rejected push is visible on
            // the dashboard, not just in the unified log. `applyManifestUpdated`
            // already logs the rejection via `CastleWallLog.ipc.notice`; the full
            // IPC nack is a new wire message type (frozen-surface change) and is
            // tracked as a separate PR per the re-gate observability note.
            if applied != nil {
                stateQueue.sync {
                    manifestReceived = true
                    cancelUnboundTimerIfBoundLocked()
                }
                emitAvailabilityReport(trigger: .manifestApplied)
            } else {
                CastleWallLog.ipc.notice(
                    "manifest_updated rejected; manifest_received NOT advanced (prior policy retained)"
                )
            }
        case .decisionResponse:
            // Operator-approval / -deny resume path; round-trip wiring
            // for uncertain-flow resume lands in the Alpha-4 install
            // scope alongside `resumeFlow(_:with:)` on NEFilterDataProvider.
            CastleWallLog.lifecycle.notice(
                "decision_response received; resume path lands in Alpha-4"
            )
        default:
            // Other inbound types (audit_drain_request, status_request,
            // etc.) are not consumed by the extension side today; log
            // and drop so unknown traffic does not silently desync.
            CastleWallLog.ipc.notice(
                "unhandled inbound message type; dropping"
            )
        }
    }

    private func installClientListenersIfNeeded() {
        let shouldInstall = stateQueue.sync { () -> Bool in
            if listenersInstalled { return false }
            listenersInstalled = true
            return true
        }
        guard shouldInstall else { return }

        ipcClient.setMessageListener { [weak self] message in
            self?.handleInbound(message)
        }
        ipcClient.setTransportClosedListener { [weak self] error in
            self?.handleTransportClosed(error)
        }
    }

    private func attemptStartAndSubscribe(trigger: StartTrigger) async -> Bool {
        let shouldStop = stateQueue.sync { isStopping }
        guard !shouldStop else {
            return false
        }

        engine.armLease.resetToMissing()
        flowCache.clear()
        updateConnectionState(.handshaking)
        do {
            let identity = try await ipcClient.start()
            stateQueue.sync {
                retryDelaySeconds = Self.initialRetryDelaySeconds
                retryTimer?.cancel()
                retryTimer = nil
                connectionStateValue = .connected
                manifestReceived = false
                armLeaseReceived = false
                lastAcceptedLeaseUpdatedAt = nil
                providerUnboundAuditSent = false
                lastFlowDecisionAvailabilityReport = nil
                connectedFortressId = identity.fortressId
            }
            ipcClient.send(
                IPCBridgeNotifications.buildSubscribeRequest(),
                onError: handleSendError
            )
            scheduleUnboundAuditCheck(trigger: trigger.token.description)
            startAvailabilityReportTimer()
            emitAvailabilityReport(trigger: .connected)
            CastleWallLog.lifecycle.notice("ExtensionDispatcher connected; trigger=\(Self.publicText(trigger.token), privacy: .public)")
            return true
        } catch {
            let ipcError = normalizeError(error)
            logStartFailure(ipcError)
            updateConnectionState(.deadChannel)
            scheduleReconnect(reason: .startFailure(trigger))
            return false
        }
    }

    private func logStartFailure(_ error: IPCClientError) {
        switch error {
        case .alreadyStarted:
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: alreadyStarted")
        case .notStarted:
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: notStarted")
        case .transportClosed:
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: transportClosed")
        case .connectFailed(let reason):
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: connectFailed reason=\(reason)")
        case .framingError(let reason):
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: framingError reason=\(reason)")
        case .envelopeMalformed(let reason):
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: envelopeMalformed reason=\(reason)")
        case .handshakeTimeout:
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: handshakeTimeout")
        case .handshakeRejected(let reason):
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: handshakeRejected reason=\(reason)")
        case .socketPathTooLong(let maxBytes, let actual):
            CastleWallLog.lifecycle.error(
                "ExtensionDispatcher start failed: socketPathTooLong actual=\(actual) max=\(maxBytes)"
            )
        case .sendFailed(let reason):
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: sendFailed reason_class=\(Self.publicText(Self.sendFailureClass(reason)), privacy: .public) reason=\(reason)")
        case .sendBeforeHandshake:
            CastleWallLog.lifecycle.error("ExtensionDispatcher start failed: sendBeforeHandshake")
        }
    }

    private func scheduleUnboundAuditCheck(trigger: String) {
        stateQueue.sync {
            unboundTimer?.cancel()
            let timer = DispatchSource.makeTimerSource(queue: stateQueue)
            timer.schedule(deadline: .now() + Self.unboundAuditDelaySeconds)
            timer.setEventHandler { [weak self] in
                self?.emitProviderUnboundAuditLocked(trigger: "bind-timeout-\(trigger)")
            }
            unboundTimer = timer
            timer.resume()
        }
    }

    private func cancelUnboundTimerIfBoundLocked() {
        guard connectionStateValue == .connected && manifestReceived && armLeaseReceived else {
            return
        }
        unboundTimer?.cancel()
        unboundTimer = nil
        CastleWallLog.lifecycle.notice("ExtensionDispatcher bound: manifest_received=true arm_lease_received=true")
    }

    private func startAvailabilityReportTimer() {
        stateQueue.sync {
            availabilityReportTimer?.cancel()
            let timer = DispatchSource.makeTimerSource(queue: stateQueue)
            timer.schedule(
                deadline: .now() + Self.availabilityReportIntervalSeconds,
                repeating: Self.availabilityReportIntervalSeconds
            )
            timer.setEventHandler { [weak self] in
                DispatchQueue.global(qos: .utility).async {
                    self?.emitAvailabilityReport(trigger: .timer)
                }
            }
            availabilityReportTimer = timer
            timer.resume()
        }
    }

    private func availabilitySnapshotForCurrentState(
        providerBoundOverride: Bool? = nil
    ) -> EnforcementAvailabilitySnapshotBody {
        let providerBound = stateQueue.sync {
            providerBoundOverride ?? (
                connectionStateValue == .connected &&
                manifestReceived &&
                armLeaseReceived &&
                !isStopping
            )
        }
        return engine.enforcementAvailabilitySnapshot(providerBound: providerBound)
    }

    /// True at most once per `flowDecisionAvailabilityReportMinIntervalSeconds`.
    private func claimFlowDecisionAvailabilityReport() -> Bool {
        return stateQueue.sync {
            let now = DispatchTime.now()
            if let last = lastFlowDecisionAvailabilityReport,
               now < last + Self.flowDecisionAvailabilityReportMinIntervalSeconds {
                return false
            }
            lastFlowDecisionAvailabilityReport = now
            return true
        }
    }

    private func emitAvailabilityReport(
        trigger: AvailabilityReportTrigger,
        providerBoundOverride: Bool? = nil
    ) {
        let context = stateQueue.sync { () -> (String, AuditProducerSigning)? in
            guard connectionStateValue == .connected else { return nil }
            guard let fortressId = connectedFortressId else { return nil }
            guard let signer = auditProducerSigner else { return nil }
            return (fortressId, signer)
        }
        guard let (fortressId, signer) = context else {
            return
        }
        let enforcement = availabilitySnapshotForCurrentState(
            providerBoundOverride: providerBoundOverride
        )
        auditProducerChain.buildSignedAvailabilityReport(
            enforcement: enforcement,
            fortressId: fortressId,
            signer: signer
        ) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let message):
                self.ipcClient.send(message, onError: self.handleSendError)
            case .failure(let error):
                CastleWallLog.lifecycle.error(
                    "\(Self.auditDropLogPrefix) path=availability-signing-failure trigger=\(Self.publicText(trigger.token), privacy: .public) reason_class=\(Self.publicText(Self.signingErrorClass(error)), privacy: .public) reason=\(Self.signingErrorLabel(error)) decision: dropping enforcement availability report (fail-closed)"
                )
            }
        }
    }

    private func maybeEmitProviderUnboundAudit(trigger: String) {
        stateQueue.sync {
            emitProviderUnboundAuditLocked(trigger: trigger)
        }
    }

    private func emitProviderUnboundAuditLocked(trigger: String) {
        guard connectionStateValue == .connected else {
            return
        }
        guard !(manifestReceived && armLeaseReceived) else {
            return
        }
        guard !providerUnboundAuditSent else {
            return
        }
        providerUnboundAuditSent = true
        let fortressId = connectedFortressId ?? "unknown"
        CastleWallLog.lifecycle.error(
            "ExtensionDispatcher provider_unbound: trigger=\(trigger) manifest_received=\(self.manifestReceived) arm_lease_received=\(self.armLeaseReceived)"
        )
        ipcClient.send(
            ExtensionDispatcher.buildProviderUnboundAudit(
                fortressId: fortressId,
                trigger: trigger,
                manifestReceived: manifestReceived,
                armLeaseReceived: armLeaseReceived
            ),
            onError: handleSendError
        )
    }

    static func buildProviderUnboundAudit(
        fortressId: String,
        trigger: String,
        manifestReceived: Bool,
        armLeaseReceived: Bool,
        timestamp: String = ExtensionDispatcher.isoTimestamp()
    ) -> IpcMessage {
        return .auditEmit(event: .object([
            "schema_version": .number(1),
            "layer": .string("l1"),
            "timestamp": .string(timestamp),
            "fortress_id": .string(fortressId),
            "event_type": .string("provider_unbound"),
            "agent": .null,
            "destination": .null,
            "decision": .null,
            "rule_id": .null,
            "details": .object([
                "source": .string("macos_extension"),
                "trigger": .string(trigger),
                "manifest_received": .bool(manifestReceived),
                "arm_lease_received": .bool(armLeaseReceived)
            ])
        ]))
    }

    private static func isoTimestamp() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }

    private func normalizeError(_ error: Error) -> IPCClientError {
        if let ipcError = error as? IPCClientError {
            return ipcError
        }
        return .sendFailed(String(describing: error))
    }

    private func handleTransportClosed(_ error: IPCClientError) {
        let shouldStop = stateQueue.sync { isStopping }
        guard !shouldStop else { return }

        engine.armLease.resetToMissing()
        flowCache.clear()
        updateConnectionState(.deadChannel)
        CastleWallLog.lifecycle.error(
            "ExtensionDispatcher transport dropped; scheduling reconnect error_class=\(Self.publicText(Self.ipcErrorClass(error)), privacy: .public) reason=\(String(describing: error))"
        )
        scheduleReconnect(reason: .transportDropped)
    }

    private func handleSendError(_ error: IPCClientError) {
        sendErrorHandler(error)
        switch error {
        case .transportClosed, .sendFailed:
            ipcClient.close()
            handleTransportClosed(error)
        default:
            return
        }
    }

    private func scheduleReconnect(reason: ReconnectReason) {
        stateQueue.async {
            guard !self.isStopping else { return }

            #if DEBUG
            self.reconnectScheduledCountValue += 1
            #endif

            self.retryTimer?.cancel()
            self.retryTimer = nil
            self.unboundTimer?.cancel()
            self.unboundTimer = nil
            self.availabilityReportTimer?.cancel()
            self.availabilityReportTimer = nil

            let base = self.retryDelaySeconds
            let jitterRange = base * Self.retryJitterPercent
            let jitter = Double.random(in: -jitterRange...jitterRange)
            let delay = max(0.5, min(Self.maxRetryDelaySeconds, base + jitter))
            self.retryDelaySeconds = min(Self.maxRetryDelaySeconds, max(base * 2.0, 1.0))
            self.connectionStateValue = .retrying

            CastleWallLog.lifecycle.notice(
                "ExtensionDispatcher reconnect scheduled in \(delay, format: .fixed(precision: 2))s; reason=\(Self.publicText(reason.token), privacy: .public)"
            )

            let timer = DispatchSource.makeTimerSource(queue: self.stateQueue)
            timer.schedule(deadline: .now() + delay)
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                self.retryTimer = nil
                Task {
                    _ = await self.attemptStartAndSubscribe(trigger: .retry)
                }
            }
            self.retryTimer = timer
            timer.resume()
        }
    }

    private func updateConnectionState(_ newValue: ConnectionState) {
        stateQueue.sync {
            connectionStateValue = newValue
            if newValue != .connected {
                unboundTimer?.cancel()
                unboundTimer = nil
                availabilityReportTimer?.cancel()
                availabilityReportTimer = nil
            }
        }
    }

    private func recordDroppedVerdict(state: ConnectionState) {
        stateQueue.async {
            self.verdictsDroppedDeadChannel += 1
            let now = Date()
            guard now.timeIntervalSince(self.lastVerdictDropLogAt) >= 60 else {
                return
            }
            CastleWallLog.ipc.notice(
                "ExtensionDispatcher dropped \(self.verdictsDroppedDeadChannel) verdict notifications while state=\(Self.publicText(state.token), privacy: .public)"
            )
            self.lastVerdictDropLogAt = now
            self.verdictsDroppedDeadChannel = 0
        }
    }
}
