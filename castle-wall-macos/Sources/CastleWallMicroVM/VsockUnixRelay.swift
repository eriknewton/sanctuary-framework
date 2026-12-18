// Path B virtio-vsock -> owner-only (0600) Unix Domain Socket Relay.
//
// Accepts VZVirtioSocketConnection streams on the configured host vsock port
// and relays framed bytes bidirectionally to Sanctuary's host gate socket,
// enforcing full ancestor directory custody, post-connect `getpeereid` UID
// authentication, blocking/poll safety, and coordinated half-close teardown.

import Darwin
import Foundation
import Virtualization

public enum VsockRelayError: Error, Equatable, CustomStringConvertible {
    case invalidSocketPath(String)
    case insecureSocketParent(String)
    case connectFailed(Int32)

    public var description: String {
        switch self {
        case .invalidSocketPath(let msg): return "invalid host socket path: \(msg)"
        case .insecureSocketParent(let msg): return "insecure host socket parent: \(msg)"
        case .connectFailed(let code): return "host gate socket connect failed (errno=\(code))"
        }
    }
}

public final class VsockUnixRelay: NSObject, VZVirtioSocketListenerDelegate {
    public static let maxUnixSocketPathBytes = 103

    public let hostSocketPath: String
    public let maxConcurrentConnections: Int
    public let halfCloseGraceSeconds: TimeInterval

    private let lock = NSLock()
    private var activeConnectionsCount: Int = 0

    public var activeConnections: Int {
        lock.lock()
        defer { lock.unlock() }
        return activeConnectionsCount
    }

    public init(
        hostSocketPath: String,
        maxConcurrentConnections: Int = 16,
        halfCloseGraceSeconds: TimeInterval = 2.0
    ) throws {
        guard hostSocketPath.hasPrefix("/") else {
            throw VsockRelayError.invalidSocketPath("path must be absolute")
        }
        guard hostSocketPath.utf8.count <= Self.maxUnixSocketPathBytes else {
            throw VsockRelayError.invalidSocketPath("exceeds \(Self.maxUnixSocketPathBytes) UTF-8 bytes")
        }
        guard maxConcurrentConnections >= 1 && maxConcurrentConnections <= 128 else {
            throw VsockRelayError.invalidSocketPath("maxConcurrentConnections must be 1..128")
        }
        guard halfCloseGraceSeconds >= 0.05 && halfCloseGraceSeconds <= 60.0 else {
            throw VsockRelayError.invalidSocketPath("halfCloseGraceSeconds must be 0.05..60.0")
        }
        self.hostSocketPath = hostSocketPath
        self.maxConcurrentConnections = maxConcurrentConnections
        self.halfCloseGraceSeconds = halfCloseGraceSeconds
        super.init()
        try Self.verifySecureSocketPathAncestors(of: hostSocketPath)
    }

    public static func verifySecureSocketPathAncestors(of socketPath: String) throws {
        let parentPath = (socketPath as NSString).deletingLastPathComponent
        var st = Darwin.stat()
        guard Darwin.lstat(parentPath, &st) == 0 else {
            throw VsockRelayError.insecureSocketParent("parent directory does not exist")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw VsockRelayError.insecureSocketParent("parent path must be a non-symlink directory")
        }
        let uid = Darwin.getuid()
        guard st.st_uid == uid else {
            throw VsockRelayError.insecureSocketParent("parent uid \(st.st_uid) != operator uid \(uid)")
        }
        guard (st.st_mode & 0o077) == 0 else {
            throw VsockRelayError.insecureSocketParent("parent directory must have mode 0700")
        }

        guard let resolvedPtr = Darwin.realpath(parentPath, nil) else {
            throw VsockRelayError.insecureSocketParent("realpath failed on parent directory")
        }
        defer { Darwin.free(resolvedPtr) }
        var cur = (String(cString: resolvedPtr) as NSString).deletingLastPathComponent

        while true {
            var anc = Darwin.stat()
            guard Darwin.lstat(cur, &anc) == 0, (anc.st_mode & S_IFMT) == S_IFDIR else {
                throw VsockRelayError.insecureSocketParent("ancestor \(cur) is not a real directory")
            }
            guard anc.st_uid == 0 || anc.st_uid == uid else {
                throw VsockRelayError.insecureSocketParent("ancestor \(cur) owned by untrusted uid \(anc.st_uid)")
            }
            let writableByGroupOrOther = (anc.st_mode & 0o022) != 0
            let isSticky = (anc.st_mode & S_ISVTX) != 0
            if writableByGroupOrOther && !isSticky {
                throw VsockRelayError.insecureSocketParent(
                    "ancestor \(cur) is group/world-writable without sticky bit"
                )
            }
            if cur == "/" { break }
            let next = (cur as NSString).deletingLastPathComponent
            if next == cur || next.isEmpty { break }
            cur = next
        }
    }

    public func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        let rawFd = connection.fileDescriptor
        guard rawFd >= 0 else { return false }
        let dupFd = Darwin.dup(rawFd)
        guard dupFd >= 0 else { return false }
        _ = Darwin.fcntl(dupFd, F_SETFD, FD_CLOEXEC)
        return relayConnectedGuestFd(dupFd)
    }

    /// Relays an owned `guestFd` (closed by this method on all paths) to `hostSocketPath`.
    @discardableResult
    public func relayConnectedGuestFd(_ guestFd: Int32) -> Bool {
        guard guestFd >= 0 else { return false }

        lock.lock()
        if activeConnectionsCount >= maxConcurrentConnections {
            lock.unlock()
            _ = Darwin.close(guestFd)
            return false
        }
        activeConnectionsCount += 1
        lock.unlock()

        let hostFd: Int32
        do {
            hostFd = try Self.connectOwnerUnixSocket(path: hostSocketPath)
        } catch {
            _ = Darwin.close(guestFd)
            releaseSlot()
            return false
        }

        let fl = Darwin.fcntl(guestFd, F_GETFL)
        if fl >= 0 {
            _ = Darwin.fcntl(guestFd, F_SETFL, fl & ~O_NONBLOCK)
        }
        var one: Int32 = 1
        _ = Darwin.setsockopt(guestFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        let grace = halfCloseGraceSeconds
        let graceNs = UInt64(max(0.05, grace) * 1_000_000_000.0)
        let stateLock = NSLock()
        var closedBoth = false
        var forceShutdownIssued = false
        var completedDirections = 0
        var lastActivityUptimeNs: UInt64 = DispatchTime.now().uptimeNanoseconds

        let recordActivity: () -> Void = {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            stateLock.lock()
            lastActivityUptimeNs = nowNs
            stateLock.unlock()
        }

        func scheduleHalfCloseCheck(afterNs delayNs: UInt64) {
            let clampedNs = Int(min(delayNs, UInt64(Int.max)))
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .nanoseconds(clampedNs)) {
                var nextDelayNs: UInt64? = nil
                stateLock.lock()
                if !closedBoth && !forceShutdownIssued && completedDirections < 2 {
                    let nowNs = DispatchTime.now().uptimeNanoseconds
                    let elapsedNs = nowNs >= lastActivityUptimeNs ? (nowNs - lastActivityUptimeNs) : 0
                    if elapsedNs >= graceNs {
                        forceShutdownIssued = true
                        _ = Darwin.shutdown(hostFd, SHUT_RDWR)
                        _ = Darwin.shutdown(guestFd, SHUT_RDWR)
                    } else {
                        nextDelayNs = graceNs - elapsedNs
                    }
                }
                stateLock.unlock()
                if let remainingNs = nextDelayNs {
                    scheduleHalfCloseCheck(afterNs: remainingNs)
                }
            }
        }

        let finishDirection: (_ dstFd: Int32, _ cleanEof: Bool) -> Void = { dstFd, cleanEof in
            var armGraceCheck = false
            let nowNs = DispatchTime.now().uptimeNanoseconds
            stateLock.lock()
            completedDirections += 1
            lastActivityUptimeNs = nowNs
            if !closedBoth {
                if cleanEof {
                    _ = Darwin.shutdown(dstFd, SHUT_WR)
                    if completedDirections < 2 && !forceShutdownIssued {
                        armGraceCheck = true
                    }
                } else if !forceShutdownIssued {
                    forceShutdownIssued = true
                    _ = Darwin.shutdown(hostFd, SHUT_RDWR)
                    _ = Darwin.shutdown(guestFd, SHUT_RDWR)
                }
            }
            stateLock.unlock()
            if armGraceCheck {
                scheduleHalfCloseCheck(afterNs: graceNs)
            }
        }

        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let cleanEof = Self.pumpAllBytes(from: guestFd, to: hostFd, onActivity: recordActivity)
            finishDirection(hostFd, cleanEof)
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let cleanEof = Self.pumpAllBytes(from: hostFd, to: guestFd, onActivity: recordActivity)
            finishDirection(guestFd, cleanEof)
            group.leave()
        }

        group.notify(queue: DispatchQueue.global(qos: .utility)) { [weak self] in
            stateLock.lock()
            closedBoth = true
            _ = Darwin.close(guestFd)
            _ = Darwin.close(hostFd)
            stateLock.unlock()
            self?.releaseSlot()
        }
        return true
    }

    private func releaseSlot() {
        lock.lock()
        activeConnectionsCount = max(0, activeConnectionsCount - 1)
        lock.unlock()
    }

    private static func connectOwnerUnixSocket(path: String) throws -> Int32 {
        try verifySecureSocketPathAncestors(of: path)

        var lst = Darwin.stat()
        guard Darwin.lstat(path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFSOCK else {
            throw VsockRelayError.connectFailed(ENOENT)
        }
        let expectedUid = Darwin.getuid()
        guard lst.st_uid == expectedUid else {
            throw VsockRelayError.insecureSocketParent("socket owner uid mismatch")
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VsockRelayError.connectFailed(Darwin.errno)
        }
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = Darwin.sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8CString)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count <= maxSunPath else {
            _ = Darwin.close(fd)
            throw VsockRelayError.invalidSocketPath("sockaddr_un overflow")
        }
        addr.sun_len = UInt8(MemoryLayout<Darwin.sockaddr_un>.size)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxSunPath) { dst in
                for idx in 0..<utf8.count {
                    dst[idx] = utf8[idx]
                }
            }
        }

        let connectRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<Darwin.sockaddr_un>.size))
            }
        }
        if connectRc != 0 {
            let err = Darwin.errno
            _ = Darwin.close(fd)
            throw VsockRelayError.connectFailed(err)
        }

        // Authenticate the connected peer UID directly on the socket descriptor (TOCTOU-proof).
        var peerUid: uid_t = UInt32.max
        var peerGid: gid_t = UInt32.max
        if Darwin.getpeereid(fd, &peerUid, &peerGid) != 0 || peerUid != expectedUid {
            _ = Darwin.close(fd)
            throw VsockRelayError.insecureSocketParent("connected socket peer uid mismatch")
        }
        return fd
    }

    private static func waitReadableOrWritable(fd: Int32, events: Int16) -> Bool {
        var pfd = Darwin.pollfd(fd: fd, events: events, revents: 0)
        while true {
            let rc = Darwin.poll(&pfd, 1, 5_000)
            if rc > 0 {
                return (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) == 0 || (pfd.revents & events) != 0
            }
            if rc < 0 && Darwin.errno == EINTR {
                continue
            }
            return false
        }
    }

    private static func pumpAllBytes(
        from srcFd: Int32,
        to dstFd: Int32,
        onActivity: () -> Void
    ) -> Bool {
        var buffer = [UInt8](repeating: 0, count: 32_768)
        while true {
            let nRead = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(srcFd, base, rawBuf.count)
            }
            if nRead == 0 {
                return true
            }
            if nRead < 0 {
                let err = Darwin.errno
                if err == EINTR { continue }
                if err == EAGAIN && waitReadableOrWritable(fd: srcFd, events: Int16(POLLIN)) { continue }
                return false
            }
            onActivity()

            var written = 0
            while written < nRead {
                let nWritten = buffer.withUnsafeBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.write(dstFd, base.advanced(by: written), nRead - written)
                }
                if nWritten > 0 {
                    written += nWritten
                    onActivity()
                } else if nWritten < 0 {
                    let err = Darwin.errno
                    if err == EINTR { continue }
                    if err == EAGAIN && waitReadableOrWritable(fd: dstFd, events: Int16(POLLOUT)) { continue }
                    return false
                } else {
                    return false
                }
            }
        }
    }
}
