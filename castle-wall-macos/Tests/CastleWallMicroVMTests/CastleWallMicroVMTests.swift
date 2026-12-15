import CastleWallMicroVM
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

    private func writeArtifact(_ name: String, sizeBytes: Int = 4096) throws -> String {
        let url = tempRoot.appendingPathComponent(name)
        let data = Data(repeating: 0x5A, count: sizeBytes)
        try data.write(to: url)
        return url.path
    }

    func testBuildConfigurationEnforcesZeroNetworkDevicesAndSingleVsock() throws {
        let fakeHome = tempRoot.appendingPathComponent("home")
        let workspace = fakeHome.appendingPathComponent("Projects/demo")
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)

        let kernel = try writeArtifact("vmlinuz")
        let initrd = try writeArtifact("initramfs.cpio")
        // Sector-aligned raw disk image (512-byte multiple) for VZDiskImageStorageDeviceAttachment
        let rootfs = try writeArtifact("rootfs.img", sizeBytes: 65_536)
        let jail = try writeArtifact("sanctuary-jail")
        let sock = tempRoot.appendingPathComponent("gate.sock").path

        let opts = try MicroVMConfigBuilder.parseArguments(
            [
                "--kernel", kernel,
                "--initramfs", initrd,
                "--rootfs", rootfs,
                "--jail-bin", jail,
                "--host-socket", sock,
                "--vsock-port", "7305",
                "--cpus", "2",
                "--memory-mib", "512",
                "--ro-share", "workspace:\(workspace.path)",
            ],
            operatorHome: fakeHome.path
        )

        XCTAssertEqual(opts.vsockPort, 7305)
        XCTAssertEqual(opts.mounts.count, 1)
        XCTAssertTrue(opts.mounts[0].readOnly)

        let cfg = try MicroVMConfigBuilder.buildConfiguration(opts)
        XCTAssertTrue(cfg.networkDevices.isEmpty, "Path B microVM must attach zero network devices")
        XCTAssertEqual(cfg.socketDevices.count, 1)
        XCTAssertEqual(cfg.directorySharingDevices.count, 1)
    }

    func testRejectsNetworkDeviceAttachmentAndSymlinksAndSensitiveMounts() throws {
        let fakeHome = tempRoot.appendingPathComponent("home")
        let sshDir = fakeHome.appendingPathComponent(".ssh")
        let sanctuaryDir = fakeHome.appendingPathComponent(".sanctuary")
        let projectDir = fakeHome.appendingPathComponent("Code/safe")
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: sanctuaryDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: projectDir, withIntermediateDirectories: true)

        // Operator home root itself is refused
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.validateShareMount(
                tag: "home",
                hostPath: fakeHome.path,
                readOnly: true,
                operatorHome: fakeHome.path
            )
        )
        // ~/.ssh and ~/.sanctuary are refused
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.validateShareMount(
                tag: "keys",
                hostPath: sshDir.path,
                readOnly: true,
                operatorHome: fakeHome.path
            )
        )
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.validateShareMount(
                tag: "fortress",
                hostPath: sanctuaryDir.path,
                readOnly: true,
                operatorHome: fakeHome.path
            )
        )
        // Symlink mount is refused
        let linkPath = tempRoot.appendingPathComponent("link-dir").path
        try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: projectDir.path)
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.validateShareMount(
                tag: "symlink",
                hostPath: linkPath,
                readOnly: true,
                operatorHome: fakeHome.path
            )
        )
        // Symlink artifact is refused by O_NOFOLLOW
        let realKernel = try writeArtifact("real-kernel")
        let symlinkKernel = tempRoot.appendingPathComponent("link-kernel").path
        try FileManager.default.createSymbolicLink(atPath: symlinkKernel, withDestinationPath: realKernel)
        XCTAssertThrowsError(
            try MicroVMConfigBuilder.verifyRegularNonSymlinkFile(symlinkKernel, label: "kernel")
        )

        // assertZeroNetworkDevices rejects any VZNetworkDeviceConfiguration
        let cfg = VZVirtualMachineConfiguration()
        let netDev = VZVirtioNetworkDeviceConfiguration()
        netDev.attachment = VZNATNetworkDeviceAttachment()
        cfg.networkDevices = [netDev]
        XCTAssertThrowsError(try MicroVMConfigBuilder.assertZeroNetworkDevices(cfg)) { err in
            XCTAssertEqual(err as? MicroVMConfigError, .networkDeviceForbidden)
        }
    }

    func testVsockUnixRelayPumpsBidirectionalFramesAndEnforces0700AndCap() throws {
        // Group-readable parent directory (0755) must be refused
        let insecureDir = tempRoot.appendingPathComponent("world-dir")
        try FileManager.default.createDirectory(
            at: insecureDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        XCTAssertThrowsError(
            try VsockUnixRelay(hostSocketPath: insecureDir.appendingPathComponent("g.sock").path)
        )

        // Secure 0700 parent directory
        let secureDir = tempRoot.appendingPathComponent("gate-0700")
        try FileManager.default.createDirectory(
            at: secureDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let sockPath = secureDir.appendingPathComponent("g.sock").path

        // Bind a real AF_UNIX echo server simulating the Sanctuary host gate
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

        let acceptDone = expectation(description: "host gate echoed frame")
        DispatchQueue.global().async {
            let clientFd = Darwin.accept(serverFd, nil, nil)
            guard clientFd >= 0 else { return }
            var buf = [UInt8](repeating: 0, count: 256)
            let n = Darwin.read(clientFd, &buf, buf.count)
            if n > 0 {
                _ = Darwin.write(clientFd, buf, n)
            }
            _ = Darwin.close(clientFd)
            acceptDone.fulfill()
        }

        let relay = try VsockUnixRelay(hostSocketPath: sockPath, maxConcurrentConnections: 1)
        var pair: [Int32] = [-1, -1]
        XCTAssertEqual(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        let guestClientFd = pair[0]
        let guestRelaySideFd = pair[1]
        defer { _ = Darwin.close(guestClientFd) }

        XCTAssertTrue(relay.relayConnectedGuestFd(guestRelaySideFd))

        let payload = Array("{\"id\":\"1\",\"ok\":true}".utf8)
        XCTAssertEqual(Darwin.write(guestClientFd, payload, payload.count), payload.count)
        _ = Darwin.shutdown(guestClientFd, SHUT_WR)

        var echoed = [UInt8](repeating: 0, count: 64)
        let nEcho = Darwin.read(guestClientFd, &echoed, echoed.count)
        XCTAssertEqual(nEcho, payload.count)
        XCTAssertEqual(Array(echoed.prefix(nEcho)), payload)

        wait(for: [acceptDone], timeout: 5.0)
    }
}
