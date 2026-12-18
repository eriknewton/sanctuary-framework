// Path B Daily-Driver macOS MicroVM Configuration Builder (Apple Virtualization.framework).
//
// Enforces NIC-less guest isolation (networkDevices = []), TOCTOU-free SHA-256
// verification into a private 0700 staging directory (O_RDONLY | O_NOFOLLOW |
// O_NONBLOCK), reserved `sanctuary_runtime` read-only delivery of static
// `sanctuary-jail` + `guest-launch.json`, and descriptor-verified VirtioFS
// directory containment strictly inside the operator's home directory.

import CryptoKit
import Darwin
import Foundation
import Virtualization

public struct PinnedBootArtifact: Equatable {
    public let path: String
    public let expectedSha256: String

    public init(path: String, expectedSha256: String) throws {
        let normalized = expectedSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalized.count == 64,
              normalized.unicodeScalars.allSatisfy({
                  ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102)
              }) else {
            throw MicroVMConfigError.invalidArtifact("expectedSha256 must be 64 lowercase hex characters")
        }
        guard path.hasPrefix("/") else {
            throw MicroVMConfigError.invalidArtifact("artifact path must be absolute")
        }
        self.path = path
        self.expectedSha256 = normalized
    }
}

public struct MicroVMShareMount: Equatable {
    public let tag: String
    public let resolvedHostPath: String
    public let readOnly: Bool
    internal let expectedDev: dev_t
    internal let expectedIno: ino_t

    internal init(
        tag: String,
        resolvedHostPath: String,
        readOnly: Bool,
        expectedDev: dev_t,
        expectedIno: ino_t
    ) {
        self.tag = tag
        self.resolvedHostPath = resolvedHostPath
        self.readOnly = readOnly
        self.expectedDev = expectedDev
        self.expectedIno = expectedIno
    }
}

public struct MicroVMLaunchOptions: Equatable {
    public let kernel: PinnedBootArtifact
    public let initramfs: PinnedBootArtifact
    public let rootfs: PinnedBootArtifact
    public let jailBinary: PinnedBootArtifact
    public let hostSocketPath: String
    public let operatorHome: String
    public let vsockPort: UInt32
    public let cpuCount: Int
    public let memorySizeBytes: UInt64
    public let mounts: [MicroVMShareMount]
    public let guestAgentArgv: [String]
}

public enum MicroVMConfigError: Error, Equatable, CustomStringConvertible {
    case invalidArguments(String)
    case invalidArtifact(String)
    case forbiddenMount(String)
    case networkDeviceForbidden

    public var description: String {
        switch self {
        case .invalidArguments(let msg): return "invalid arguments: \(msg)"
        case .invalidArtifact(let msg): return "invalid artifact: \(msg)"
        case .forbiddenMount(let msg): return "forbidden mount: \(msg)"
        case .networkDeviceForbidden: return "Path B invariant violated: networkDevices must be empty"
        }
    }
}

public final class PreparedMicroVMRuntime {
    public let configuration: VZVirtualMachineConfiguration
    public let stagingDirectoryURL: URL
    private var retainedDirectoryFds: [Int32]
    private let lock = NSLock()
    private var cleanedUp = false

    internal init(
        configuration: VZVirtualMachineConfiguration,
        stagingDirectoryURL: URL,
        retainedDirectoryFds: [Int32]
    ) {
        self.configuration = configuration
        self.stagingDirectoryURL = stagingDirectoryURL
        self.retainedDirectoryFds = retainedDirectoryFds
    }

    public func cleanup() {
        lock.lock()
        if cleanedUp {
            lock.unlock()
            return
        }
        cleanedUp = true
        let fds = retainedDirectoryFds
        retainedDirectoryFds = []
        lock.unlock()

        for fd in fds where fd >= 0 {
            _ = Darwin.close(fd)
        }
        try? FileManager.default.removeItem(at: stagingDirectoryURL)
    }

    deinit {
        cleanup()
    }
}

public enum MicroVMConfigBuilder {
    public static let reservedRuntimeVirtioFsTag = "sanctuary_runtime"

    private static let forbiddenTopHomeEntriesLower: Set<String> = [
        "library",
        "sanctuary-fortress-key-backups",
    ]

    private static let forbiddenHomeRoots: Set<String> = [
        "/", "/Users", "/Users/Shared", "/home", "/System", "/Library",
        "/Applications", "/Volumes", "/Network", "/bin", "/sbin", "/usr",
        "/etc", "/private", "/private/etc", "/private/var", "/private/tmp",
        "/var", "/tmp", "/dev", "/cores",
    ]

    private static let forbiddenSystemSubtrees: [String] = [
        "/System", "/Library", "/Applications", "/bin", "/sbin", "/usr",
        "/etc", "/private/etc", "/private/var/db", "/private/var/root",
        "/dev", "/cores",
    ]

    private static func isSameOrWithin(_ candidate: String, root: String) -> Bool {
        if root == "/" { return true }
        return candidate == root || candidate.hasPrefix(root + "/")
    }

    private static func isValidTag(_ tag: String) -> Bool {
        guard tag.count >= 2 && tag.count <= 36 else { return false }
        guard let first = tag.unicodeScalars.first,
              first.value >= 97 && first.value <= 122 else { return false }
        for scalar in tag.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 97 && v <= 122) || (v >= 48 && v <= 57) || v == 95 || v == 45
            if !ok { return false }
        }
        return true
    }

    private static func realpathString(_ path: String) throws -> String {
        guard let ptr = Darwin.realpath(path, nil) else {
            throw MicroVMConfigError.forbiddenMount("realpath failed for \(path)")
        }
        defer { Darwin.free(ptr) }
        return String(cString: ptr)
    }

    public static func validateShareMount(
        tag: String,
        hostPath: String,
        readOnly: Bool,
        operatorHome: String = NSHomeDirectory()
    ) throws -> MicroVMShareMount {
        guard isValidTag(tag) else {
            throw MicroVMConfigError.forbiddenMount("invalid VirtioFS tag '\(tag)'")
        }
        let normalizedTag = tag.lowercased().replacingOccurrences(of: "-", with: "_")
        guard normalizedTag != reservedRuntimeVirtioFsTag else {
            throw MicroVMConfigError.forbiddenMount("VirtioFS tag '\(tag)' is reserved")
        }
        guard hostPath.hasPrefix("/"), operatorHome.hasPrefix("/") else {
            throw MicroVMConfigError.forbiddenMount("VirtioFS and operatorHome paths must be absolute")
        }

        var homeStat = Darwin.stat()
        guard Darwin.lstat(operatorHome, &homeStat) == 0,
              (homeStat.st_mode & S_IFMT) == S_IFDIR else {
            throw MicroVMConfigError.forbiddenMount("operatorHome must be a real non-symlink directory")
        }

        var lst = Darwin.stat()
        guard Darwin.lstat(hostPath, &lst) == 0 else {
            throw MicroVMConfigError.forbiddenMount("VirtioFS path for '\(tag)' does not exist")
        }
        if (lst.st_mode & S_IFMT) == S_IFLNK || (lst.st_mode & S_IFMT) != S_IFDIR {
            throw MicroVMConfigError.forbiddenMount("VirtioFS path for '\(tag)' must be a non-symlink directory")
        }

        let resolvedHome = try realpathString(operatorHome)
        let resolvedMount = try realpathString(hostPath)

        if forbiddenHomeRoots.contains(resolvedHome) ||
           forbiddenSystemSubtrees.contains(where: { isSameOrWithin(resolvedHome, root: $0) }) {
            throw MicroVMConfigError.forbiddenMount("refusing system root as operatorHome")
        }
        if forbiddenSystemSubtrees.contains(where: {
            isSameOrWithin(resolvedMount, root: $0) || isSameOrWithin($0, root: resolvedMount)
        }) {
            throw MicroVMConfigError.forbiddenMount("refusing protected system path")
        }
        guard resolvedHome != "/", resolvedMount != resolvedHome else {
            throw MicroVMConfigError.forbiddenMount("refusing operator home root or filesystem root")
        }
        let homePrefix = resolvedHome + "/"
        guard resolvedMount.hasPrefix(homePrefix) else {
            throw MicroVMConfigError.forbiddenMount("mount '\(tag)' must reside strictly inside operator home")
        }

        let rel = String(resolvedMount.dropFirst(homePrefix.count))
        let segments = rel.split(separator: "/").map(String.init)
        guard let firstSeg = segments.first, !segments.isEmpty else {
            throw MicroVMConfigError.forbiddenMount("refusing operator home root")
        }
        // Case-insensitive match blocks `~/library` on default macOS case-insensitive APFS.
        if forbiddenTopHomeEntriesLower.contains(firstSeg.lowercased()) {
            throw MicroVMConfigError.forbiddenMount("refusing protected operator path ~/\(firstSeg)")
        }
        for seg in segments where seg.hasPrefix(".") {
            throw MicroVMConfigError.forbiddenMount("refusing hidden/dot directory component '\(seg)'")
        }

        let uid = Darwin.getuid()
        var cur = resolvedMount
        while true {
            var ast = Darwin.stat()
            guard Darwin.lstat(cur, &ast) == 0, (ast.st_mode & S_IFMT) == S_IFDIR else {
                throw MicroVMConfigError.forbiddenMount("ancestor \(cur) must be a real directory")
            }
            guard ast.st_uid == uid else {
                throw MicroVMConfigError.forbiddenMount("directory \(cur) uid \(ast.st_uid) != operator uid \(uid)")
            }
            guard (ast.st_mode & 0o022) == 0 else {
                throw MicroVMConfigError.forbiddenMount("directory \(cur) must not be group/world-writable")
            }
            if cur == resolvedHome { break }
            let parent = (cur as NSString).deletingLastPathComponent
            if parent == cur || parent.isEmpty { break }
            cur = parent
        }

        return MicroVMShareMount(
            tag: tag,
            resolvedHostPath: resolvedMount,
            readOnly: readOnly,
            expectedDev: lst.st_dev,
            expectedIno: lst.st_ino
        )
    }

    public static func parseArguments(
        _ args: [String],
        defaultOperatorHome: String = NSHomeDirectory()
    ) throws -> MicroVMLaunchOptions {
        let flagArgs: [String]
        let guestArgv: [String]
        if let sepIdx = args.firstIndex(of: "--") {
            flagArgs = Array(args[..<sepIdx])
            guestArgv = Array(args[args.index(after: sepIdx)...])
        } else {
            flagArgs = args
            guestArgv = []
        }

        guard !guestArgv.isEmpty,
              guestArgv.allSatisfy({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) else {
            throw MicroVMConfigError.invalidArguments("missing `-- <guest-agent-cmd...>`")
        }

        var values: [String: String] = [:]
        var rawShares: [(tag: String, dir: String, readOnly: Bool)] = []
        var seenTags = Set<String>()
        var i = 0

        while i < flagArgs.count {
            let flag = flagArgs[i]
            guard i + 1 < flagArgs.count else {
                throw MicroVMConfigError.invalidArguments("\(flag) requires a value")
            }
            let val = flagArgs[i + 1]
            i += 2

            if flag == "--ro-share" || flag == "--rw-share" {
                guard let colon = val.firstIndex(of: ":") else {
                    throw MicroVMConfigError.invalidArguments("\(flag) requires <tag:/abs/path>")
                }
                let tag = String(val[..<colon])
                let dir = String(val[val.index(after: colon)...])
                if seenTags.contains(tag) {
                    throw MicroVMConfigError.forbiddenMount("duplicate VirtioFS tag '\(tag)'")
                }
                seenTags.insert(tag)
                rawShares.append((tag: tag, dir: dir, readOnly: flag == "--ro-share"))
            } else {
                if values[flag] != nil {
                    throw MicroVMConfigError.invalidArguments("duplicate flag \(flag)")
                }
                values[flag] = val
            }
        }

        if values["--operator-home"] != nil {
            throw MicroVMConfigError.invalidArguments("--operator-home CLI override is forbidden")
        }
        let operatorHome = defaultOperatorHome
        let mounts = try rawShares.map { item in
            try validateShareMount(
                tag: item.tag,
                hostPath: item.dir,
                readOnly: item.readOnly,
                operatorHome: operatorHome
            )
        }

        guard let kernelPath = values["--kernel"],
              let kernelSha = values["--kernel-sha256"],
              let initrdPath = values["--initramfs"],
              let initrdSha = values["--initramfs-sha256"],
              let rootfsPath = values["--rootfs"],
              let rootfsSha = values["--rootfs-sha256"],
              let jailPath = values["--jail-bin"],
              let jailSha = values["--jail-sha256"],
              let hostSocket = values["--host-socket"] else {
            throw MicroVMConfigError.invalidArguments(
                "required: --kernel/--kernel-sha256 --initramfs/--initramfs-sha256 --rootfs/--rootfs-sha256 --jail-bin/--jail-sha256 --host-socket"
            )
        }

        let vsockPort = try UInt32(values["--vsock-port"] ?? "7301").flatMap { p in
            (p >= 1024 && p <= 65535) ? p : nil
        } ?? { throw MicroVMConfigError.invalidArguments("--vsock-port must be 1024..65535") }()

        let cpus = try Int(values["--cpus"] ?? "2").flatMap { c in
            (c >= 1 && c <= 16) ? c : nil
        } ?? { throw MicroVMConfigError.invalidArguments("--cpus must be 1..16") }()

        let memMiB = try UInt64(values["--memory-mib"] ?? "1024").flatMap { m in
            (m >= 256 && m <= 32768) ? m : nil
        } ?? { throw MicroVMConfigError.invalidArguments("--memory-mib must be 256..32768") }()

        return MicroVMLaunchOptions(
            kernel: try PinnedBootArtifact(path: kernelPath, expectedSha256: kernelSha),
            initramfs: try PinnedBootArtifact(path: initrdPath, expectedSha256: initrdSha),
            rootfs: try PinnedBootArtifact(path: rootfsPath, expectedSha256: rootfsSha),
            jailBinary: try PinnedBootArtifact(path: jailPath, expectedSha256: jailSha),
            hostSocketPath: hostSocket,
            operatorHome: operatorHome,
            vsockPort: vsockPort,
            cpuCount: cpus,
            memorySizeBytes: memMiB * 1024 * 1024,
            mounts: mounts,
            guestAgentArgv: guestArgv
        )
    }

    public static func assertZeroNetworkDevices(_ cfg: VZVirtualMachineConfiguration) throws {
        if !cfg.networkDevices.isEmpty {
            throw MicroVMConfigError.networkDeviceForbidden
        }
    }

    private static func createPrivateStagingDirectory() throws -> URL {
        var template = Array("/tmp/sanc-mvm-stage-XXXXXX".utf8CString)
        let createdPtr = template.withUnsafeMutableBufferPointer { buf -> UnsafeMutablePointer<CChar>? in
            guard let base = buf.baseAddress else { return nil }
            return Darwin.mkdtemp(base)
        }
        guard let ptr = createdPtr else {
            throw MicroVMConfigError.invalidArtifact("mkdtemp staging directory failed")
        }
        let path = String(cString: ptr)
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == Darwin.getuid(),
              (st.st_mode & 0o077) == 0 else {
            try? FileManager.default.removeItem(atPath: path)
            throw MicroVMConfigError.invalidArtifact("staging directory failed 0700 custody check")
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    public static func stageAndVerifyArtifact(
        _ artifact: PinnedBootArtifact,
        destinationURL: URL,
        finalMode: mode_t = 0o400,
        label: String
    ) throws {
        let srcFd = Darwin.open(artifact.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard srcFd >= 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) could not be opened O_NOFOLLOW")
        }
        defer { _ = Darwin.close(srcFd) }

        var st = Darwin.stat()
        guard Darwin.fstat(srcFd, &st) == 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) fstat failed")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG && st.st_size > 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) must be a non-empty regular file")
        }

        let fl = Darwin.fcntl(srcFd, F_GETFL)
        if fl >= 0 {
            _ = Darwin.fcntl(srcFd, F_SETFL, fl & ~O_NONBLOCK)
        }

        let dstFd = Darwin.open(destinationURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard dstFd >= 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) staged copy creation failed")
        }
        var dstClosed = false
        defer {
            if !dstClosed { _ = Darwin.close(dstFd) }
        }

        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 65_536)
        var totalRead: Int64 = 0

        while true {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(srcFd, base, raw.count)
            }
            if n == 0 { break }
            if n < 0 {
                if Darwin.errno == EINTR { continue }
                throw MicroVMConfigError.invalidArtifact("\(label) read failed")
            }
            totalRead += Int64(n)
            hasher.update(data: buf.prefix(n))

            var written = 0
            while written < n {
                let w = buf.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.write(dstFd, base.advanced(by: written), n - written)
                }
                if w > 0 {
                    written += w
                } else if w < 0 && Darwin.errno == EINTR {
                    continue
                } else {
                    throw MicroVMConfigError.invalidArtifact("\(label) staged write failed")
                }
            }
        }

        guard totalRead > 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) staged zero bytes")
        }
        guard Darwin.fchmod(dstFd, finalMode) == 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) fchmod failed")
        }
        dstClosed = true
        guard Darwin.close(dstFd) == 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) close failed")
        }

        let digestHex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        guard digestHex == artifact.expectedSha256 else {
            throw MicroVMConfigError.invalidArtifact(
                "\(label) SHA-256 mismatch (expected \(artifact.expectedSha256), got \(digestHex))"
            )
        }
    }

    private static func openVerifiedMountDirectory(
        _ mount: MicroVMShareMount,
        operatorHome: String
    ) throws -> (fd: Int32, verifiedPath: String) {
        let dirFd = Darwin.open(mount.resolvedHostPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard dirFd >= 0 else {
            throw MicroVMConfigError.forbiddenMount("failed to open mount '\(mount.tag)' O_DIRECTORY|O_NOFOLLOW")
        }
        var closeOnExit = true
        defer {
            if closeOnExit { _ = Darwin.close(dirFd) }
        }

        var fst = Darwin.stat()
        guard Darwin.fstat(dirFd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFDIR,
              fst.st_dev == mount.expectedDev,
              fst.st_ino == mount.expectedIno else {
            throw MicroVMConfigError.forbiddenMount("directory identity changed before attach for '\(mount.tag)'")
        }

        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let rc = pathBuf.withUnsafeMutableBufferPointer { buf -> Int32 in
            guard let base = buf.baseAddress else { return -1 }
            return Darwin.fcntl(dirFd, F_GETPATH, base)
        }
        guard rc == 0 else {
            throw MicroVMConfigError.forbiddenMount("F_GETPATH failed for '\(mount.tag)'")
        }
        let kernelPath = String(cString: pathBuf)
        let rechecked = try validateShareMount(
            tag: mount.tag,
            hostPath: kernelPath,
            readOnly: mount.readOnly,
            operatorHome: operatorHome
        )
        guard rechecked.expectedDev == mount.expectedDev && rechecked.expectedIno == mount.expectedIno else {
            throw MicroVMConfigError.forbiddenMount("recheck inode drift for '\(mount.tag)'")
        }
        closeOnExit = false
        return (fd: dirFd, verifiedPath: rechecked.resolvedHostPath)
    }

    public static func prepareStagedRuntime(_ options: MicroVMLaunchOptions) throws -> PreparedMicroVMRuntime {
        let stageDir = try createPrivateStagingDirectory()
        var openedDirFds: [Int32] = []
        var succeeded = false
        defer {
            if !succeeded {
                for fd in openedDirFds where fd >= 0 { _ = Darwin.close(fd) }
                try? FileManager.default.removeItem(at: stageDir)
            }
        }

        let stagedKernel = stageDir.appendingPathComponent("vmlinuz")
        let stagedInitrd = stageDir.appendingPathComponent("initramfs")
        let stagedRootfs = stageDir.appendingPathComponent("rootfs.img")
        let runtimeDir = stageDir.appendingPathComponent("guest-runtime", isDirectory: true)
        try FileManager.default.createDirectory(
            at: runtimeDir,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        let stagedJail = runtimeDir.appendingPathComponent("sanctuary-jail")

        try stageAndVerifyArtifact(options.kernel, destinationURL: stagedKernel, finalMode: 0o400, label: "kernel")
        try stageAndVerifyArtifact(options.initramfs, destinationURL: stagedInitrd, finalMode: 0o400, label: "initramfs")
        try stageAndVerifyArtifact(options.rootfs, destinationURL: stagedRootfs, finalMode: 0o400, label: "rootfs")
        try stageAndVerifyArtifact(options.jailBinary, destinationURL: stagedJail, finalMode: 0o555, label: "jail-bin")

        let jailedArgv = ["/mnt/sanctuary-runtime/sanctuary-jail", "--profile", "plugin-v1", "--"] + options.guestAgentArgv
        let serializedMounts: [[String: Any]] = options.mounts.map { mount in
            [
                "tag": mount.tag,
                "read_only": mount.readOnly,
            ]
        }
        let launchManifest: [String: Any] = [
            "contract": "sanctuary.path-b.guest-launch.v1",
            "vsock_host_cid": 2,
            "vsock_port": options.vsockPort,
            "guest_unix_gate_socket": "/run/sanctuary/gate.sock",
            "seccomp_profile": "plugin-v1",
            "mounts": serializedMounts,
            "jailed_exec_argv": jailedArgv,
        ]
        let manifestBytes = try JSONSerialization.data(withJSONObject: launchManifest, options: [.sortedKeys])
        let manifestURL = runtimeDir.appendingPathComponent("guest-launch.json")
        try manifestBytes.write(to: manifestURL, options: .atomic)
        _ = Darwin.chmod(manifestURL.path, 0o444)

        let cfg = VZVirtualMachineConfiguration()
        cfg.cpuCount = options.cpuCount
        cfg.memorySize = options.memorySizeBytes

        let boot = VZLinuxBootLoader(kernelURL: stagedKernel)
        boot.initialRamdiskURL = stagedInitrd
        boot.commandLine = "console=hvc0 root=/dev/vda ro quiet init=/sbin/sanctuary-init sanctuary.runtime_tag=\(reservedRuntimeVirtioFsTag) sanctuary.vsock_port=\(options.vsockPort)"
        cfg.bootLoader = boot

        let disk = try VZDiskImageStorageDeviceAttachment(url: stagedRootfs, readOnly: true)
        cfg.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]

        cfg.networkDevices = []
        try assertZeroNetworkDevices(cfg)

        cfg.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        let devNullFd = Darwin.open("/dev/null", O_RDONLY | O_NONBLOCK)
        guard devNullFd >= 0 else {
            throw MicroVMConfigError.invalidArtifact("failed to open /dev/null for serial console input")
        }
        _ = Darwin.fcntl(devNullFd, F_SETFD, FD_CLOEXEC)
        openedDirFds.append(devNullFd)
        let serialReadHandle = FileHandle(fileDescriptor: devNullFd, closeOnDealloc: false)
        let serialWriteHandle = FileHandle(fileDescriptor: STDOUT_FILENO, closeOnDealloc: false)
        let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()
        serialPort.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: serialReadHandle,
            fileHandleForWriting: serialWriteHandle
        )
        cfg.serialPorts = [serialPort]

        let runtimeShare = VZSharedDirectory(url: runtimeDir, readOnly: true)
        let runtimeFs = VZVirtioFileSystemDeviceConfiguration(tag: reservedRuntimeVirtioFsTag)
        runtimeFs.share = VZSingleDirectoryShare(directory: runtimeShare)

        var fsDevices: [VZVirtioFileSystemDeviceConfiguration] = [runtimeFs]
        for mount in options.mounts {
            guard mount.tag.lowercased().replacingOccurrences(of: "-", with: "_") != reservedRuntimeVirtioFsTag else {
                throw MicroVMConfigError.forbiddenMount("VirtioFS tag '\(mount.tag)' is reserved")
            }
            let opened = try openVerifiedMountDirectory(mount, operatorHome: options.operatorHome)
            openedDirFds.append(opened.fd)
            let sharedDir = VZSharedDirectory(url: URL(fileURLWithPath: opened.verifiedPath), readOnly: mount.readOnly)
            let fs = VZVirtioFileSystemDeviceConfiguration(tag: mount.tag)
            fs.share = VZSingleDirectoryShare(directory: sharedDir)
            fsDevices.append(fs)
        }
        cfg.directorySharingDevices = fsDevices

        succeeded = true
        return PreparedMicroVMRuntime(
            configuration: cfg,
            stagingDirectoryURL: stageDir,
            retainedDirectoryFds: openedDirFds
        )
    }
}
