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
/// blocks this device's key. A blocked key's votes count write-only and its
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
    /// block across reinstalls. Nil where DeviceCheck is unsupported.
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
    /// Sends `report` to the relay's POST /attest/integrity under an assertion
    /// covering its exact bytes. Returns whether the relay now holds this
    /// device's key as blocked. Throws only when the report couldn't be sent.
    @discardableResult
    public func reportIntegrity(_ report: DeviceIntegrityReport = DeviceIntegrity.assess(),
                                relay: URL, idToken: String,
                                session: URLSession = .shared) async throws -> Bool {
        try await attestKey()
        var report = report
        if report.deviceToken == nil { report.deviceToken = await DeviceIntegrity.deviceCheckToken() }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let body = try encoder.encode(report)
        let token = try await attestToken(requestData: body)
        var request = URLRequest(url: relay.appendingPathComponent("attest/integrity"))
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(idToken)", forHTTPHeaderField: "Authorization")
        request.setValue("ios", forHTTPHeaderField: "X-Attest-Platform")
        request.setValue(String(decoding: token, as: UTF8.self), forHTTPHeaderField: "X-Attest-Token")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw ShywareError.apiError("The device integrity report was not accepted.")
        }
        let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        return answer?["blocked"] as? Bool ?? false
    }

    /// Starts clearing this phone's blocked key: a fresh Didit scan matched
    /// against the account's enrollment portrait (relay POST /attest/clear/start,
    /// enclave /recovery/device/start). Open the returned URL, then call
    /// `completeDeviceClear`. Normal phones never need this; only a key the
    /// relay blocked (`reportIntegrity` returned true) does.
    public func startDeviceClear(enrollmentSessionId: String, relay: URL, idToken: String,
                                 session: URLSession = .shared) async throws -> VoteRecoverySession {
        let data = try await signedRelayPost("attest/clear/start", body: ["enrollment_session_id": enrollmentSessionId],
                                             relay: relay, idToken: idToken, session: session)
        return try JSONDecoder().decode(VoteRecoverySession.self, from: data)
    }

    /// Finishes the clear once the scan is done. Returns true when the relay
    /// cleared the key: reads, changes and recovery work on this phone again.
    @discardableResult
    public func completeDeviceClear(sessionId: String, enrollmentSessionId: String, relay: URL, idToken: String,
                                    session: URLSession = .shared) async throws -> Bool {
        var body = ["session_id": sessionId, "enrollment_session_id": enrollmentSessionId]
        // Clears the phone's DeviceCheck block bit along with the key.
        if let deviceToken = await DeviceIntegrity.deviceCheckToken() { body["device_token"] = deviceToken }
        let data = try await signedRelayPost("attest/clear", body: body,
                                             relay: relay, idToken: idToken, session: session)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["cleared"] as? Bool ?? false
    }

    private func signedRelayPost(_ path: String, body: [String: String], relay: URL, idToken: String,
                                 session: URLSession) async throws -> Data {
        try await attestKey()
        let bytes = try JSONSerialization.data(withJSONObject: body, options: .sortedKeys)
        let token = try await attestToken(requestData: bytes)
        var request = URLRequest(url: relay.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.httpBody = bytes
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(idToken)", forHTTPHeaderField: "Authorization")
        request.setValue("ios", forHTTPHeaderField: "X-Attest-Platform")
        request.setValue(String(decoding: token, as: UTF8.self), forHTTPHeaderField: "X-Attest-Token")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw ShywareError.apiError("No response from the relay.") }
        guard (200..<300).contains(http.statusCode) else {
            let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? String
            throw ShywareError.apiError(message ?? "The relay refused this request (\(http.statusCode)).")
        }
        return data
    }
}
