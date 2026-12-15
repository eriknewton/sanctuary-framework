// Path B Daily-Driver macOS MicroVM Configuration Builder (Apple Virtualization.framework).
//
// Enforces NIC-less guest isolation (networkDevices = []), O_NOFOLLOW regular-file
// boot artifact checks, and strict VirtioFS host-directory boundary validation
// on macOS 13+.

import Darwin
import Foundation
import Virtualization

public struct MicroVMShareMount: Equatable {
    public let tag: String
    public let resolvedHostPath: String
    public let readOnly: Bool

    public init(tag: String, resolvedHostPath: String, readOnly: Bool) {
        self.tag = tag
        self.resolvedHostPath = resolvedHostPath
        self.readOnly = readOnly
    }
}

public struct MicroVMLaunchOptions: Equatable {
    public let kernelPath: String
    public let initramfsPath: String
    public let rootfsPath: String
    public let jailBinaryPath: String
    public let hostSocketPath: String
    public let vsockPort: UInt32
    public let cpuCount: Int
    public let memorySizeBytes: UInt64
    public let mounts: [MicroVMShareMount]

    public init(
        kernelPath: String,
        initramfsPath: String,
        rootfsPath: String,
        jailBinaryPath: String,
        hostSocketPath: String,
        vsockPort: UInt32 = 7301,
        cpuCount: Int = 2,
        memorySizeBytes: UInt64 = 1024 * 1024 * 1024,
        mounts: [MicroVMShareMount] = []
    ) {
        self.kernelPath = kernelPath
        self.initramfsPath = initramfsPath
        self.rootfsPath = rootfsPath
        self.jailBinaryPath = jailBinaryPath
        self.hostSocketPath = hostSocketPath
        self.vsockPort = vsockPort
        self.cpuCount = cpuCount
        self.memorySizeBytes = memorySizeBytes
        self.mounts = mounts
    }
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

public enum MicroVMConfigBuilder {
    private static let forbiddenSystemPrefixes: [String] = [
        "/System", "/Library", "/Applications", "/Users", "/Volumes", "/Network",
        "/bin", "/sbin", "/usr", "/etc", "/private/etc", "/var",
        "/private/var/db", "/private/var/root", "/dev", "/cores",
    ]

    private static let forbiddenHomeSubtrees: [String] = [
        ".sanctuary", ".ssh", ".gnupg", ".aws", ".config", ".claude", ".codex",
        ".gemini", ".hermes", ".npmrc", ".netrc", "Library",
        "sanctuary-fortress-key-backups",
    ]

    private static let forbiddenBasenames: Set<String> = [
        ".sanctuary", ".ssh", ".gnupg", ".aws", ".git", ".env",
    ]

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

    private static func isSameOrWithin(_ candidate: String, root: String) -> Bool {
        if root == "/" { return true }
        return candidate == root || candidate.hasPrefix(root + "/")
    }

    public static func verifyRegularNonSymlinkFile(_ path: String, label: String) throws {
        guard path.hasPrefix("/") else {
            throw MicroVMConfigError.invalidArtifact("\(label) must be an absolute path")
        }
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) could not be opened O_NOFOLLOW")
        }
        defer { _ = Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) fstat failed")
        }
        let isRegular = (st.st_mode & S_IFMT) == S_IFREG
        guard isRegular && st.st_size > 0 else {
            throw MicroVMConfigError.invalidArtifact("\(label) must be a non-empty regular file")
        }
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
        guard hostPath.hasPrefix("/") else {
            throw MicroVMConfigError.forbiddenMount("VirtioFS path for '\(tag)' must be absolute")
        }

        var lst = Darwin.stat()
        guard Darwin.lstat(hostPath, &lst) == 0 else {
            throw MicroVMConfigError.forbiddenMount("VirtioFS path for '\(tag)' does not exist")
        }
        if (lst.st_mode & S_IFMT) == S_IFLNK || (lst.st_mode & S_IFMT) != S_IFDIR {
            throw MicroVMConfigError.forbiddenMount("VirtioFS path for '\(tag)' must be a non-symlink directory")
        }

        guard let resolvedPtr = Darwin.realpath(hostPath, nil) else {
            throw MicroVMConfigError.forbiddenMount("realpath failed for '\(tag)'")
        }
        defer { Darwin.free(resolvedPtr) }
        let resolvedMount = String(cString: resolvedPtr)

        let resolvedHome: String
        if let homePtr = Darwin.realpath(operatorHome, nil) {
            defer { Darwin.free(homePtr) }
            resolvedHome = String(cString: homePtr)
        } else {
            resolvedHome = URL(fileURLWithPath: operatorHome).standardizedFileURL.path
        }

        if resolvedMount == "/" || isSameOrWithin(resolvedHome, root: resolvedMount) {
            throw MicroVMConfigError.forbiddenMount("refusing root or ancestor of operator home")
        }
        let base = URL(fileURLWithPath: resolvedMount).lastPathComponent
        if forbiddenBasenames.contains(base) {
            throw MicroVMConfigError.forbiddenMount("refusing sensitive basename '\(base)'")
        }
        for prefix in forbiddenSystemPrefixes {
            if prefix == "/Users" && resolvedMount != "/Users" && resolvedMount != "/Users/Shared" {
                continue
            }
            if isSameOrWithin(resolvedMount, root: prefix) {
                throw MicroVMConfigError.forbiddenMount("refusing protected system path \(prefix)")
            }
        }
        for rel in forbiddenHomeSubtrees {
            let forbidden = resolvedHome + "/" + rel
            if isSameOrWithin(resolvedMount, root: forbidden) || isSameOrWithin(forbidden, root: resolvedMount) {
                throw MicroVMConfigError.forbiddenMount("refusing protected operator path ~/\(rel)")
            }
        }
        return MicroVMShareMount(tag: tag, resolvedHostPath: resolvedMount, readOnly: readOnly)
    }

    public static func parseArguments(
        _ args: [String],
        operatorHome: String = NSHomeDirectory()
    ) throws -> MicroVMLaunchOptions {
        var values: [String: String] = [:]
        var mounts: [MicroVMShareMount] = []
        var seenTags = Set<String>()
        var i = 0

        while i < args.count {
            let flag = args[i]
            guard i + 1 < args.count else {
                throw MicroVMConfigError.invalidArguments("\(flag) requires a value")
            }
            let val = args[i + 1]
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
                mounts.append(
                    try validateShareMount(
                        tag: tag,
                        hostPath: dir,
                        readOnly: flag == "--ro-share",
                        operatorHome: operatorHome
                    )
                )
            } else {
                if values[flag] != nil {
                    throw MicroVMConfigError.invalidArguments("duplicate flag \(flag)")
                }
                values[flag] = val
            }
        }

        guard let kernel = values["--kernel"],
              let initramfs = values["--initramfs"],
              let rootfs = values["--rootfs"],
              let jailBin = values["--jail-bin"],
              let hostSocket = values["--host-socket"] else {
            throw MicroVMConfigError.invalidArguments(
                "required: --kernel --initramfs --rootfs --jail-bin --host-socket"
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
            kernelPath: kernel,
            initramfsPath: initramfs,
            rootfsPath: rootfs,
            jailBinaryPath: jailBin,
            hostSocketPath: hostSocket,
            vsockPort: vsockPort,
            cpuCount: cpus,
            memorySizeBytes: memMiB * 1024 * 1024,
            mounts: mounts
        )
    }

    public static func assertZeroNetworkDevices(_ cfg: VZVirtualMachineConfiguration) throws {
        if !cfg.networkDevices.isEmpty {
            throw MicroVMConfigError.networkDeviceForbidden
        }
    }

    public static func buildConfiguration(_ options: MicroVMLaunchOptions) throws -> VZVirtualMachineConfiguration {
        try verifyRegularNonSymlinkFile(options.kernelPath, label: "kernel")
        try verifyRegularNonSymlinkFile(options.initramfsPath, label: "initramfs")
        try verifyRegularNonSymlinkFile(options.rootfsPath, label: "rootfs")
        try verifyRegularNonSymlinkFile(options.jailBinaryPath, label: "jail-bin")

        let cfg = VZVirtualMachineConfiguration()
        cfg.cpuCount = options.cpuCount
        cfg.memorySize = options.memorySizeBytes

        let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: options.kernelPath))
        boot.initialRamdiskURL = URL(fileURLWithPath: options.initramfsPath)
        boot.commandLine = "console=hvc0 root=/dev/vda ro quiet"
        cfg.bootLoader = boot

        let disk = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: options.rootfsPath),
            readOnly: true
        )
        cfg.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]

        // Path B invariant: zero virtual network interfaces attached.
        cfg.networkDevices = []
        try assertZeroNetworkDevices(cfg)

        cfg.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        cfg.directorySharingDevices = options.mounts.map { mount in
            let sharedDir = VZSharedDirectory(
                url: URL(fileURLWithPath: mount.resolvedHostPath),
                readOnly: mount.readOnly
            )
            let fs = VZVirtioFileSystemDeviceConfiguration(tag: mount.tag)
            fs.share = VZSingleDirectoryShare(directory: sharedDir)
            return fs
        }
        return cfg
    }
}
