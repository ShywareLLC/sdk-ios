import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif
import CryptoKit
#if canImport(MachO)
import MachO
#endif

/// The app's own tripwire: signs of careless tampering, sent to the relay under
/// an App Attest assertion (POST /attest/integrity), where any signal, or a
/// code hash a supermajority of other phones on the same build don't share,
/// suspends this device's key. A suspended key's votes count write-only and its
/// claims (such as a device age signal) are ignored.
///
/// A hooked app can lie here: this catches tweaks that don't bother hiding,
/// not a careful attacker. The relay's memory of the key (assertion counter,
/// accounts per key) and a Didit scan do the rest.
public struct DeviceIntegrityReport: Codable, Equatable, Sendable {
    public var build: String
    public var textHash: String
    public var signals: [String]
    /// DeviceCheck token: Apple's per-phone bits let the relay remember a
    /// suspension across reinstalls. Nil where DeviceCheck is unsupported.
    public var deviceToken: String? = nil

    enum CodingKeys: String, CodingKey {
        case build, textHash = "text_hash", signals, deviceToken = "device_token"
    }
}

public enum DeviceIntegrity {
    /// A fresh DeviceCheck token (base64), or nil on the simulator, in DEBUG
    /// builds, or where DeviceCheck is unsupported.
    public static func deviceCheckToken() async -> String? {
        #if canImport(DeviceCheck) && !targetEnvironment(simulator) && !DEBUG
        guard DCDevice.current.isSupported else { return nil }
        return try? await DCDevice.current.generateToken().base64EncodedString()
        #else
        return nil
        #endif
    }

    /// Libraries tweak loaders and instrumentation inject into apps.
    static let injectedLibraries = [
        "mobilesubstrate", "substrateloader", "substrateinserter", "libsubstrate", "substitute",
        "libhooker", "ellekit", "tweakinject", "frida", "cycript", "sslkillswitch", "libcycript",
    ]
    /// Files and directories that only exist on a jailbroken system.
    static let jailbreakPaths = [
        "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
        "/var/jb", "/var/binpack", "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/usr/sbin/frida-server", "/usr/lib/libsubstitute.dylib", "/etc/apt", "/private/var/lib/apt",
    ]

    /// Runs every check. On the simulator and in debug builds there is nothing
    /// to report (no App Attest, and a local build has no published twin).
    public static func assess(bundle: Bundle = .main) -> DeviceIntegrityReport {
        let build = "\(bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?")"
            + "(\(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"))"
        #if targetEnvironment(simulator) || DEBUG
        return DeviceIntegrityReport(build: build, textHash: "", signals: [])
        #else
        return DeviceIntegrityReport(build: build, textHash: mainTextHash() ?? "", signals: signals())
        #endif
    }

    static func signals(fileExists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                        loadedImages: () -> [String] = loadedImageNames,
                        environment: [String: String] = ProcessInfo.processInfo.environment,
                        sandboxWritable: () -> Bool = canWriteOutsideSandbox) -> [String] {
        var found: [String] = []
        for image in loadedImages() {
            let name = (image as NSString).lastPathComponent.lowercased()
            if let match = injectedLibraries.first(where: { name.contains($0) }) {
                found.append("dylib:\(match)")
            }
        }
        for path in jailbreakPaths where fileExists(path) {
            found.append("file:\(path)")
        }
        if environment["DYLD_INSERT_LIBRARIES"] != nil {
            found.append("env:dyld_insert_libraries")
        }
        if sandboxWritable() {
            found.append("sandbox:writable")
        }
        return Array(Set(found)).sorted()
    }

    static func loadedImageNames() -> [String] {
        #if canImport(MachO)
        return (0..<_dyld_image_count()).compactMap { _dyld_get_image_name($0).map { String(cString: $0) } }
        #else
        return []
        #endif
    }

    static func canWriteOutsideSandbox() -> Bool {
        let path = "/private/shyware-integrity-\(UUID().uuidString)"
        guard (try? Data().write(to: URL(fileURLWithPath: path))) != nil else { return false }
        try? FileManager.default.removeItem(atPath: path)
        return true
    }

    /// SHA-256 of the main executable's __TEXT segment as mapped in memory.
    /// Every genuine copy of one build has the same bytes there (they are
    /// position-independent and never written); an inline hook patches them.
    static func mainTextHash() -> String? {
        #if canImport(MachO)
        guard let header = _dyld_get_image_header(0) else { return nil }
        guard header.pointee.magic == MH_MAGIC_64 else { return nil }
        var command = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let load = command.assumingMemoryBound(to: load_command.self).pointee
            if load.cmd == LC_SEGMENT_64 {
                let segment = command.assumingMemoryBound(to: segment_command_64.self).pointee
                let name = withUnsafeBytes(of: segment.segname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
                if name == "__TEXT" {
                    let bytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(header), count: Int(segment.vmsize))
                    return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
                }
            }
            command = command.advanced(by: Int(load.cmdsize))
        }
        return nil
        #else
        return nil
        #endif
    }
}

extension AppAttestProvider {
    /// Thumbprint's relay, as the signed-in account (DeviceMemory does the rest).
    private func thumbprintRelay(_ relay: URL, idToken: String, session: URLSession) -> DeviceMemory.Relay {
        DeviceMemory.relay(base: relay.absoluteString, headers: ["Authorization": "Bearer \(idToken)"], session: session)
    }

    /// Sends `report` to the relay's POST /attest/integrity under an assertion covering its exact
    /// bytes (DeviceMemory.reportIntegrity). Returns whether the relay now holds this device's key
    /// as suspended. Throws only when the report couldn't be sent.
    @discardableResult
    public func reportIntegrity(_ report: DeviceIntegrityReport = DeviceIntegrity.assess(),
                                relay: URL, idToken: String,
                                session: URLSession = .shared) async throws -> Bool {
        try await attestKey()
        return try await DeviceMemory.reportIntegrity(report, assertion: DeviceMemory.assertion(self),
                                                      relay: thumbprintRelay(relay, idToken: idToken, session: session))
    }

    /// Starts reinstating this phone's suspended key: Thumbprint's identity check, a fresh Didit scan
    /// matched against the account's enrollment portrait (relay POST /attest/reinstate/start). Open the
    /// returned URL, then call `completeDeviceReinstate`.
    public func startDeviceReinstate(enrollmentSessionId: String, relay: URL, idToken: String,
                                 session: URLSession = .shared) async throws -> VoteRecoverySession {
        let data = try await assertedJSON("/attest/reinstate/start", ["enrollment_session_id": enrollmentSessionId],
                                          relay: thumbprintRelay(relay, idToken: idToken, session: session))
        return try JSONDecoder().decode(VoteRecoverySession.self, from: data)
    }

    /// Finishes the reinstatement once the scan is done: the enclave's approval (/attest/reinstate/approve),
    /// Thumbprint's RA co-sign (/ra/device-reinstate), then the reinstatement on both signatures
    /// (DeviceMemory.reinstate, the same two-party reinstatement as every tenant). Returns true when reinstated.
    @discardableResult
    public func completeDeviceReinstate(sessionId: String, enrollmentSessionId: String, relay: URL, idToken: String,
                                    session: URLSession = .shared) async throws -> Bool {
        let r = thumbprintRelay(relay, idToken: idToken, session: session)
        let data = try await assertedJSON("/attest/reinstate/approve", ["session_id": sessionId, "enrollment_session_id": enrollmentSessionId], relay: r)
        guard let approval = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["approval"] as? [String: Any] else {
            throw ShywareError.apiError("The relay gave no approval for this phone.")
        }
        return try await DeviceMemory.reinstate(approval: approval, keyId: try await attestKey(), raPath: "/ra/device-reinstate",
                                            assertion: DeviceMemory.assertion(self), relay: r)
    }

    private func assertedJSON(_ path: String, _ body: [String: String], relay: DeviceMemory.Relay) async throws -> Data {
        try await attestKey()
        let bytes = try JSONSerialization.data(withJSONObject: body, options: .sortedKeys)
        let (status, out) = try await relay(path, bytes, DeviceMemory.asserted(try await DeviceMemory.assertion(self)(bytes)))
        guard (200..<300).contains(status) else {
            throw ShywareError.apiError(out["error"] as? String ?? "The relay refused this request (\(status)).")
        }
        return try JSONSerialization.data(withJSONObject: out)
    }
}
