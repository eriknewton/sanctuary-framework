// Path B virtio-vsock -> owner-only (0600) Unix Domain Socket Relay.
//
// Accepts VZVirtioSocketConnection streams on the configured host vsock port
// and relays framed bytes bidirectionally to Sanctuary's host gate socket,
// enforcing parent-directory 0700 ownership and a hard concurrent stream cap.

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

    private let lock = NSLock()
    private var activeConnectionsCount: Int = 0

    public var activeConnections: Int {
        lock.lock()
        defer { lock.unlock() }
        return activeConnectionsCount
    }

    public init(hostSocketPath: String, maxConcurrentConnections: Int = 16) throws {
        guard hostSocketPath.hasPrefix("/") else {
            throw VsockRelayError.invalidSocketPath("path must be absolute")
        }
        guard hostSocketPath.utf8.count <= Self.maxUnixSocketPathBytes else {
            throw VsockRelayError.invalidSocketPath("exceeds \(Self.maxUnixSocketPathBytes) UTF-8 bytes")
        }
        guard maxConcurrentConnections >= 1 && maxConcurrentConnections <= 128 else {
            throw VsockRelayError.invalidSocketPath("maxConcurrentConnections must be 1..128")
        }
        self.hostSocketPath = hostSocketPath
        self.maxConcurrentConnections = maxConcurrentConnections
        super.init()
        try Self.verifyOwnerOnlyParentDirectory(of: hostSocketPath)
    }

    public static func verifyOwnerOnlyParentDirectory(of socketPath: String) throws {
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

        var one: Int32 = 1
        _ = Darwin.setsockopt(guestFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            Self.pumpAllBytes(from: guestFd, to: hostFd)
            _ = Darwin.shutdown(hostFd, SHUT_WR)
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            Self.pumpAllBytes(from: hostFd, to: guestFd)
            _ = Darwin.shutdown(guestFd, SHUT_WR)
            group.leave()
        }

        group.notify(queue: DispatchQueue.global(qos: .utility)) { [weak self] in
            _ = Darwin.close(guestFd)
            _ = Darwin.close(hostFd)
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
        try verifyOwnerOnlyParentDirectory(of: path)

        var lst = Darwin.stat()
        guard Darwin.lstat(path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFSOCK else {
            throw VsockRelayError.connectFailed(ENOENT)
        }
        guard lst.st_uid == Darwin.getuid() else {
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
        return fd
    }

    private static func pumpAllBytes(from srcFd: Int32, to dstFd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 32_768)
        while true {
            let nRead = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(srcFd, base, rawBuf.count)
            }
            if nRead == 0 {
                return
            }
            if nRead < 0 {
                if Darwin.errno == EINTR { continue }
                return
            }

            var written = 0
            while written < nRead {
                let nWritten = buffer.withUnsafeBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.write(dstFd, base.advanced(by: written), nRead - written)
                }
                if nWritten > 0 {
                    written += nWritten
                } else if nWritten < 0 && Darwin.errno == EINTR {
                    continue
                } else {
                    return
                }
            }
        }
    }
}
