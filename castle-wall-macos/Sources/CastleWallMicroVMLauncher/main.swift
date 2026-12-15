// Path B NIC-less macOS MicroVM Launcher executable (`CastleWallMicroVMLauncher`).
//
// Stages SHA-256-verified boot/jail artifacts into a private 0700 directory,
// validates an Apple Virtualization.framework Linux guest with zero network
// interfaces, and attaches `VsockUnixRelay` on the configured virtio-vsock port.

import CastleWallMicroVM
import Darwin
import Dispatch
import Foundation
import Virtualization

enum LauncherBootstrap {
    private static var retainedRuntime: (PreparedMicroVMRuntime, VZVirtualMachine, VZVirtioSocketListener, VsockUnixRelay)?

    static func run() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty || args.contains("--help") || args.contains("-h") {
            let usage = """
            Usage: CastleWallMicroVMLauncher \\
              --kernel <vmlinuz> --kernel-sha256 <hex> \\
              --initramfs <initrd> --initramfs-sha256 <hex> \\
              --rootfs <rootfs.img> --rootfs-sha256 <hex> \\
              --jail-bin <sanctuary-jail> --jail-sha256 <hex> \\
              --host-socket </path/to/gate.sock> [--operator-home </Users/op>] \\
              [--vsock-port <1024..65535>] [--cpus <1..16>] [--memory-mib <256..32768>] \\
              [--ro-share <tag:/abs/dir>] [--rw-share <tag:/abs/dir>] -- <guest-agent-cmd...>
            """
            print(usage)
            return
        }

        let options = try MicroVMConfigBuilder.parseArguments(args)
        let relay = try VsockUnixRelay(hostSocketPath: options.hostSocketPath)
        let prepared = try MicroVMConfigBuilder.prepareStagedRuntime(options)
        do {
            try prepared.configuration.validate()
        } catch {
            prepared.cleanup()
            throw error
        }

        let vmQueue = DispatchQueue(label: "ai.sanctuaryprotocol.pathb.microvm")
        let vm = VZVirtualMachine(configuration: prepared.configuration, queue: vmQueue)
        let listener = VZVirtioSocketListener()
        listener.delegate = relay
        retainedRuntime = (prepared, vm, listener, relay)

        vmQueue.async {
            for case let sockDev as VZVirtioSocketDevice in vm.socketDevices {
                sockDev.setSocketListener(listener, forPort: options.vsockPort)
            }
            vm.start { result in
                switch result {
                case .success:
                    print("SANCTUARY_PATH_B_MICROVM_READY vsock_port=\(options.vsockPort) nic_count=0")
                    fflush(stdout)
                case .failure(let error):
                    prepared.cleanup()
                    fputs("CastleWallMicroVMLauncher boot failed: \(error)\n", stderr)
                    Darwin.exit(1)
                }
            }
        }
        dispatchMain()
    }
}

do {
    try LauncherBootstrap.run()
} catch {
    fputs("CastleWallMicroVMLauncher refused: \(error)\n", stderr)
    Darwin.exit(2)
}
