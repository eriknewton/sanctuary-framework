// Path B NIC-less macOS MicroVM Launcher executable (`CastleWallMicroVMLauncher`).
//
// Stages SHA-256-verified boot/jail artifacts into a private 0700 directory,
// validates an Apple Virtualization.framework Linux guest with zero network
// interfaces, attaches a Virtio serial console (`hvc0` -> stdout), and wires
// `VsockUnixRelay` plus clean guest poweroff / signal teardown.

import CastleWallMicroVM
import Darwin
import Dispatch
import Foundation
import Virtualization

final class VMExitDelegate: NSObject, VZVirtualMachineDelegate {
    private let prepared: PreparedMicroVMRuntime

    init(prepared: PreparedMicroVMRuntime) {
        self.prepared = prepared
        super.init()
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        LauncherBootstrap.finalizeOnceAndExit(
            prepared: prepared,
            exitCode: 0,
            stdoutMessage: "SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff"
        )
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        LauncherBootstrap.finalizeOnceAndExit(
            prepared: prepared,
            exitCode: 1,
            stderrMessage: "CastleWallMicroVMLauncher stopped with error: \(error)\n"
        )
    }
}

enum LauncherBootstrap {
    private static let finalizeOnceLock = NSLock()
    private static var hasFinalized = false
    private static var shutdownInProgress = false
    private static var retainedRuntime: (
        PreparedMicroVMRuntime,
        VZVirtualMachine,
        VZVirtioSocketListener,
        VsockUnixRelay,
        VMExitDelegate,
        [DispatchSourceSignal]
    )?

    fileprivate static func finalizeOnceAndExit(
        prepared: PreparedMicroVMRuntime,
        exitCode: Int32,
        stdoutMessage: String? = nil,
        stderrMessage: String? = nil
    ) -> Never {
        finalizeOnceLock.lock()
        if hasFinalized {
            finalizeOnceLock.unlock()
            while true {
                Darwin.pause()
            }
        }
        hasFinalized = true
        finalizeOnceLock.unlock()

        prepared.cleanup()
        fflush(stdout)
        fflush(stderr)
        if let outMsg = stdoutMessage {
            print(outMsg)
            fflush(stdout)
        }
        if let errMsg = stderrMessage {
            fputs(errMsg, stderr)
            fflush(stderr)
        }
        Darwin.exit(exitCode)
    }

    private static func stopVmThenCleanupAndExit(
        vm: VZVirtualMachine,
        prepared: PreparedMicroVMRuntime,
        vmQueue: DispatchQueue,
        exitCode: Int32
    ) {
        dispatchPrecondition(condition: .onQueue(vmQueue))
        if shutdownInProgress {
            return
        }
        shutdownInProgress = true

        let finalizeAndExit: () -> Void = {
            finalizeOnceAndExit(prepared: prepared, exitCode: exitCode)
        }

        if vm.canStop {
            vmQueue.asyncAfter(deadline: .now() + 2.0) {
                finalizeAndExit()
            }
            vm.stop { _ in
                finalizeAndExit()
            }
        } else {
            finalizeAndExit()
        }
    }

    static func run() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty || args.contains("--help") || args.contains("-h") {
            let usage = """
            Usage: CastleWallMicroVMLauncher \\
              --kernel <vmlinuz> --kernel-sha256 <hex> \\
              --initramfs <initrd> --initramfs-sha256 <hex> \\
              --rootfs <rootfs.img> --rootfs-sha256 <hex> \\
              --jail-bin <sanctuary-jail> --jail-sha256 <hex> \\
              --host-socket </path/to/gate.sock> \\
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
        let exitDelegate = VMExitDelegate(prepared: prepared)

        Darwin.signal(SIGINT, SIG_IGN)
        Darwin.signal(SIGTERM, SIG_IGN)
        let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: vmQueue)
        sigintSource.setEventHandler {
            stopVmThenCleanupAndExit(vm: vm, prepared: prepared, vmQueue: vmQueue, exitCode: 130)
        }
        sigintSource.resume()

        let sigtermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: vmQueue)
        sigtermSource.setEventHandler {
            stopVmThenCleanupAndExit(vm: vm, prepared: prepared, vmQueue: vmQueue, exitCode: 143)
        }
        sigtermSource.resume()

        retainedRuntime = (prepared, vm, listener, relay, exitDelegate, [sigintSource, sigtermSource])

        vmQueue.async {
            vm.delegate = exitDelegate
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
                    fflush(stderr)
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
