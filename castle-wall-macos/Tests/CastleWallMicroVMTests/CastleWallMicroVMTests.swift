import CastleWallMicroVM
import CryptoKit
import Darwin
import Foundation
import Virtualization
import XCTest

final class CastleWallMicroVMTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        let base = URL(fileURLWithPath: "/tmp")
            .appendingPathComponent("cw-mvm-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(
            at: base,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        tempRoot = base
    }

    override func tearDownWithError() throws {
        if let root = tempRoot {
            try? FileManager.default.removeItem(at: root)
        }
    }

    private func writePinnedArtifact(_ name: String, sizeBytes: Int = 4096) throws -> (path: String, sha256: String) {
        let url = tempRoot.appendingPathComponent(name)
        let data = Data(repeating: 0x5A, count: sizeBytes)
        try data.write(to: url)
        let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return (url.path, sha)
    }

    func testPrepareStagedRuntimeVerifiesDigestsStagesRuntimeShareAndEnforcesZeroNics() throws {
        let fakeHome = tempRoot.appendingPathComponent("home")
        let workspace = fakeHome.appendingPathComponent("Projects/demo")
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)

        let kernel = try writePinnedArtifact("vmlinuz")
        let initrd = try writePinnedArtifact("initramfs.cpio")
        let rootfs = try writePinnedArtifact("rootfs.img", sizeBytes: 65_536)
        let jail = try writePinnedArtifact("sanctuary-jail")
        let sock = tempRoot.appendingPathComponent("gate.sock").path

        let opts = try MicroVMConfigBuilder.parseArguments(
            [
                "--kernel", kernel.path, "--kernel-sha256", kernel.sha256,
                "--initramfs", initrd.path, "--initramfs-sha256", initrd.sha256,
                "--rootfs", rootfs.path, "--rootfs-sha256", rootfs.sha256,
                "--jail-bin", jail.path, "--jail-sha256", jail.sha256,
                "--host-socket", sock,
                "--vsock-port", "7305",
                "--cpus", "2",
                "--memory-mib", "512",
                "--ro-share", "workspace:\(workspace.path)",
                "--", "/usr/bin/node", "/workspace/agent.js",
            ],
            defaultOperatorHome: fakeHome.path
        )

        let prepared = try MicroVMConfigBuilder.prepareStagedRuntime(opts)
        defer { prepared.cleanup() }

        // Mutating the original source file after staging cannot alter the staged VM image
        try Data("tampered".utf8).write(to: URL(fileURLWithPath: kernel.path))
        let stagedKernelBytes = try Data(contentsOf: prepared.stagingDirectoryURL.appendingPathComponent("vmlinuz"))
        let stagedSha = SHA256.hash(data: stagedKernelBytes).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(stagedSha, kernel.sha256)

        // Staged runtime share carries guest-launch.json with jailed_exec_argv
        let manifestURL = prepared.stagingDirectoryURL
            .appendingPathComponent("guest-runtime/guest-launch.json")
        let manifestObj = try JSONSerialization.jsonObject(with: Data(contentsOf: manifestURL)) as? [String: Any]
        XCTAssertEqual(
            manifestObj?["jailed_exec_argv"] as? [String],
            ["/mnt/sanctuary-runtime/sanctuary-jail", "--profile", "plugin-v1", "--", "/usr/bin/node", "/workspace/agent.js"]
        )
        let manifestMounts = manifestObj?["mounts"] as? [[String: Any]]
        XCTAssertEqual(manifestMounts?.count, 1)
        XCTAssertEqual(manifestMounts?.first?["tag"] as? String, "workspace")
        XCTAssertEqual(manifestMounts?.first?["read_only"] as? Bool, true)

        let cfg = prepared.configuration
        XCTAssertTrue(cfg.networkDevices.isEmpty, "Path B microVM must attach zero network devices")
        XCTAssertEqual(cfg.serialPorts.count, 1, "Path B microVM must attach one Virtio serial console port")
        XCTAssertTrue(cfg.serialPorts[0] is VZVirtioConsoleDeviceSerialPortConfiguration)
        XCTAssertEqual(cfg.socketDevices.count, 1)
        // 1 reserved `sanctuary_runtime` share + 1 user `workspace` share
        XCTAssertEqual(cfg.directorySharingDevices.count, 2)
    }

    func testRejectsDigestMismatchFifoSystemPathsOtherUsersSymlinksAndNics() throws {
        let fakeHome = tempRoot.appendingPathComponent("home")
        let otherHome = tempRoot.appendingPathComponent("other-user/Library/Keychains")
        let sshDir = fakeHome.appendingPathComponent(".ssh")
        let hiddenDir = fakeHome.appendingPathComponent(".kube")
        let libraryDir = fakeHome.appendingPathComponent("Library/Keychains")
        let projectDir = fakeHome.appendingPathComponent("Code/safe")
        for dir in [otherHome, sshDir, hiddenDir, libraryDir, projectDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        let libraryLowercaseAlias = fakeHome.appendingPathComponent("library/Keychains")
        // System paths (/private, /private/var, /tmp), case-folded ~/library, and other users' directories are refused
        for badPath in ["/private", "/private/var", "/tmp", fakeHome.path, otherHome.path, sshDir.path, hiddenDir.path, libraryDir.path, libraryLowercaseAlias.path] {
            XCTAssertThrowsError(
                try MicroVMConfigBuilder.validateShareMount(
                    tag: "bad",
                    hostPath: badPath,
                    readOnly: true,
                    operatorHome: fakeHome.path
                ),
                "Expected refusal for \(badPath)"
            )
        }

        // Reserved tags `sanctuary_runtime` and `sanctuary-runtime` are refused
        for reservedTag in [MicroVMConfigBuilder.reservedRuntimeVirtioFsTag, "sanctuary-runtime"] {
            XCTAssertThrowsError(
                try MicroVMConfigBuilder.validateShareMount(
                    tag: reservedTag,
                    hostPath: projectDir.path,
                    readOnly: true,
                    operatorHome: fakeHome.path
                )
            )
        }

        // FIFO artifact fails closed immediately without blocking (O_NONBLOCK)
        let fifoPath = tempRoot.appendingPathComponent("fifo-kernel").path
        XCTAssertEqual(Darwin.mkfifo(fifoPath, 0o600), 0)
        let fifoArt = try PinnedBootArtifact(path: fifoPath, expectedSha256: String(repeating: "a", count: 64))
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.stageAndVerifyArtifact(
                fifoArt,
                destinationURL: tempRoot.appendingPathComponent("staged-fifo"),
                label: "kernel"
            )
        )

        // Wrong SHA-256 fails closed
        let realKernel = try writePinnedArtifact("real-kernel")
        let wrongShaArt = try PinnedBootArtifact(path: realKernel.path, expectedSha256: String(repeating: "0", count: 64))
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.stageAndVerifyArtifact(
                wrongShaArt,
                destinationURL: tempRoot.appendingPathComponent("staged-bad-sha"),
                label: "kernel"
            )
        )

        let cfg = VZVirtualMachineConfiguration()
        let netDev = VZVirtioNetworkDeviceConfiguration()
        netDev.attachment = VZNATNetworkDeviceAttachment()
        cfg.networkDevices = [netDev]
        XCTAssertThrowsError(try MicroVMConfigBuilder.assertZeroNetworkDevices(cfg))
    }

    func testVsockUnixRelayPumpsFramesAuthenticatesPeerAndReleasesSlotWhenHostClosesAgainstSilentGuest() throws {
        let insecureDir = tempRoot.appendingPathComponent("world-dir")
        try FileManager.default.createDirectory(
            at: insecureDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        XCTAssertThrowsError(
            try VsockUnixRelay(hostSocketPath: insecureDir.appendingPathComponent("g.sock").path)
        )

        let secureDir = tempRoot.appendingPathComponent("gate-0700")
        try FileManager.default.createDirectory(
            at: secureDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let sockPath = secureDir.appendingPathComponent("g.sock").path

        let serverFd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(serverFd, 0)
        defer {
            _ = Darwin.close(serverFd)
            _ = Darwin.unlink(sockPath)
        }

        var addr = Darwin.sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<Darwin.sockaddr_un>.size)
        let cstr = Array(sockPath.utf8CString)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: cstr.count) { dst in
                for idx in 0..<cstr.count { dst[idx] = cstr[idx] }
            }
        }
        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(serverFd, saPtr, socklen_t(MemoryLayout<Darwin.sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bindRc, 0)
        XCTAssertEqual(Darwin.listen(serverFd, 4), 0)

        let relay = try VsockUnixRelay(
            hostSocketPath: sockPath,
            maxConcurrentConnections: 1,
            halfCloseGraceSeconds: 0.2
        )

        // 1. Normal echo round-trip over non-blocking guest fd (verifies O_NONBLOCK normalization)
        DispatchQueue.global().async {
            let clientFd = Darwin.accept(serverFd, nil, nil)
            guard clientFd >= 0 else { return }
            var buf = [UInt8](repeating: 0, count: 256)
            let n = Darwin.read(clientFd, &buf, buf.count)
            if n > 0 { _ = Darwin.write(clientFd, buf, n) }
            _ = Darwin.close(clientFd)
        }

        var pair1: [Int32] = [-1, -1]
        XCTAssertEqual(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pair1), 0)
        defer { _ = Darwin.close(pair1[0]) }
        let origFlags = Darwin.fcntl(pair1[1], F_GETFL)
        _ = Darwin.fcntl(pair1[1], F_SETFL, origFlags | O_NONBLOCK)

        XCTAssertTrue(relay.relayConnectedGuestFd(pair1[1]))
        let payload = Array("{\"id\":\"1\",\"ok\":true}".utf8)
        XCTAssertEqual(Darwin.write(pair1[0], payload, payload.count), payload.count)
        _ = Darwin.shutdown(pair1[0], SHUT_WR)

        var echoed = [UInt8](repeating: 0, count: 64)
        let nEcho = Darwin.read(pair1[0], &echoed, echoed.count)
        XCTAssertEqual(nEcho, payload.count)
        XCTAssertEqual(Array(echoed.prefix(nEcho)), payload)

        // Wait briefly for slot release
        let deadline1 = Date().addingTimeInterval(2.0)
        while relay.activeConnections != 0 && Date() < deadline1 {
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTAssertEqual(relay.activeConnections, 0)

        // 2. Host disconnects immediately while silent guest keeps write direction open -> slot MUST still release!
        DispatchQueue.global().async {
            let clientFd = Darwin.accept(serverFd, nil, nil)
            if clientFd >= 0 { _ = Darwin.close(clientFd) }
        }
        var pair2: [Int32] = [-1, -1]
        XCTAssertEqual(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pair2), 0)
        defer { _ = Darwin.close(pair2[0]) }
        XCTAssertTrue(relay.relayConnectedGuestFd(pair2[1]))

        let deadline2 = Date().addingTimeInterval(2.0)
        while relay.activeConnections != 0 && Date() < deadline2 {
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTAssertEqual(relay.activeConnections, 0, "Silent guest must not permanently consume relay slot after host closes")

        // 3. Guest sends request + SHUT_WR while host streams chunks for ~0.45s (> 0.15s halfCloseGraceSeconds) -> full stream arrives intact!
        let streamRelay = try VsockUnixRelay(
            hostSocketPath: sockPath,
            maxConcurrentConnections: 1,
            halfCloseGraceSeconds: 0.15
        )
        DispatchQueue.global().async {
            let clientFd = Darwin.accept(serverFd, nil, nil)
            guard clientFd >= 0 else { return }
            var reqBuf = [UInt8](repeating: 0, count: 128)
            var reqBytes: [UInt8] = []
            while true {
                let n = Darwin.read(clientFd, &reqBuf, reqBuf.count)
                if n <= 0 { break }
                reqBytes.append(contentsOf: reqBuf.prefix(n))
            }
            if String(bytes: reqBytes, encoding: .utf8) == "GET /long-stream\n" {
                for idx in 1...9 {
                    Thread.sleep(forTimeInterval: 0.05)
                    let chunk = Array("seg-\(idx);".utf8)
                    _ = Darwin.write(clientFd, chunk, chunk.count)
                }
            }
            _ = Darwin.shutdown(clientFd, SHUT_WR)
            _ = Darwin.close(clientFd)
        }

        var pair3: [Int32] = [-1, -1]
        XCTAssertEqual(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pair3), 0)
        defer { _ = Darwin.close(pair3[0]) }
        XCTAssertTrue(streamRelay.relayConnectedGuestFd(pair3[1]))

        let streamReq = Array("GET /long-stream\n".utf8)
        XCTAssertEqual(Darwin.write(pair3[0], streamReq, streamReq.count), streamReq.count)
        XCTAssertEqual(Darwin.shutdown(pair3[0], SHUT_WR), 0)

        var receivedStream: [UInt8] = []
        var readChunk = [UInt8](repeating: 0, count: 128)
        while true {
            let n = Darwin.read(pair3[0], &readChunk, readChunk.count)
            if n > 0 {
                receivedStream.append(contentsOf: readChunk.prefix(n))
            } else if n < 0 && Darwin.errno == EINTR {
                continue
            } else {
                break
            }
        }
        XCTAssertEqual(
            String(bytes: receivedStream, encoding: .utf8),
            "seg-1;seg-2;seg-3;seg-4;seg-5;seg-6;seg-7;seg-8;seg-9;"
        )

        let deadline3 = Date().addingTimeInterval(2.0)
        while streamRelay.activeConnections != 0 && Date() < deadline3 {
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTAssertEqual(streamRelay.activeConnections, 0)
    }
}
