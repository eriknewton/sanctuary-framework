// Path B NIC-less macOS MicroVM Launcher executable (`CastleWallMicroVMLauncher`).
//
// Boots an Apple Virtualization.framework Linux guest with zero network
// interfaces and attaches `VsockUnixRelay` on the configured virtio-vsock port.

import CastleWallMicroVM
import Darwin
import Dispatch
import Foundation
import Virtualization

enum LauncherBootstrap {
    private static var retainedRuntime: (VZVirtualMachine, VZVirtioSocketListener, VsockUnixRelay)?

    static func run() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty || args.contains("--help") || args.contains("-h") {
            let usage = """
            Usage: CastleWallMicroVMLauncher \\
              --kernel <vmlinuz> --initramfs <initrd> --rootfs <rootfs.img> \\
              --jail-bin <sanctuary-jail> --host-socket </path/to/gate.sock> \\
              [--vsock-port <1024..65535>] [--cpus <1..16>] [--memory-mib <256..32768>] \\
              [--ro-share <tag:/abs/dir>] [--rw-share <tag:/abs/dir>]
            """
            print(usage)
            return
        }

        let options = try MicroVMConfigBuilder.parseArguments(args)
        let relay = try VsockUnixRelay(hostSocketPath: options.hostSocketPath)
        let cfg = try MicroVMConfigBuilder.buildConfiguration(options)
        try cfg.validate()

        let vmQueue = DispatchQueue(label: "ai.sanctuaryprotocol.pathb.microvm")
        let vm = VZVirtualMachine(configuration: cfg, queue: vmQueue)
        let listener = VZVirtioSocketListener()
        listener.delegate = relay
        retainedRuntime = (vm, listener, relay)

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
