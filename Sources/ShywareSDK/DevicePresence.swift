import CoreLocation
import Foundation
import MapKit
import Network

/// This device's own answer to "where is it, and is it tunnelling?", sent
/// inside a request's App Attest–signed body (`device_presence`).
///
/// The relay knows only the network exit's country (the trusted proxy's
/// IP-country), which a VPN or any relay hop moves. The device can see what
/// the network can't, and App Attest proves an unmodified app reported it:
///
/// - `vpnActive`: this app's own default route runs through a tunnel. Not
///   "any utun interface exists": iOS keeps utun interfaces for its own
///   services, so that heuristic false-alarms. A VPN on a router is invisible
///   here; the location check covers it.
/// - `inRestrictedRegion`: the device's approximate location (reduced
///   accuracy) falls in one of the relay's restricted regions. A spoofed GPS
///   position still leaves the VPN visible; defeating both takes a router VPN
///   and GPS-spoofing hardware.
///
/// Only these booleans leave the device: never its coordinates or country.
/// Sent with recovery, receipt readback and, in location-gated deployments,
/// with every cast, where it decides the ballot's posture. Never refuses a vote.
public struct DevicePresenceVerdict: Sendable, Equatable {
    public var vpnActive: Bool
    public var locationKnown: Bool
    public var inRestrictedRegion: Bool

    public init(vpnActive: Bool, locationKnown: Bool, inRestrictedRegion: Bool) {
        self.vpnActive = vpnActive
        self.locationKnown = locationKnown
        self.inRestrictedRegion = inRestrictedRegion
    }

    func body(challenge: String) -> [String: Any] {
        ["challenge": challenge, "vpn_active": vpnActive, "location_known": locationKnown, "in_restricted_region": inRestrictedRegion]
    }
}

public enum DevicePresence {
    /// Assesses this device against `restrictedRegions` (ISO 3166-1 alpha-2).
    /// Prompts for When-In-Use location the first time, if not yet decided.
    /// With `allowPrompt` false an undecided permission counts as unknown.
    public static func assess(restrictedRegions: [String], allowPrompt: Bool = true) async -> DevicePresenceVerdict {
        async let tunnel = defaultRouteIsTunnel()
        let country = await deviceRegion(allowPrompt: allowPrompt)
        let restricted = Set(restrictedRegions.map { $0.uppercased() })
        return DevicePresenceVerdict(
            vpnActive: await tunnel,
            locationKnown: country != nil,
            inRestrictedRegion: country.map { restricted.contains($0) } ?? false
        )
    }

    static let tunnelPrefixes = ["utun", "ipsec", "ppp", "tun", "tap"]

    /// Whether the interface this app's traffic leaves by is a tunnel.
    static func isTunnel(name: String, type: NWInterface.InterfaceType) -> Bool {
        type == .other || tunnelPrefixes.contains { name.hasPrefix($0) }
    }

    static func defaultRouteIsTunnel() async -> Bool {
        let viaPath: Bool = await withCheckedContinuation { continuation in
            let monitor = NWPathMonitor()
            let once = OnceFlag()
            monitor.pathUpdateHandler = { path in
                guard once.claim() else { return }
                monitor.cancel()
                // availableInterfaces is in preference order: the first is the default route.
                let first = path.availableInterfaces.first
                continuation.resume(returning: first.map { isTunnel(name: $0.name, type: $0.type) } ?? false)
            }
            monitor.start(queue: DispatchQueue(label: "shyware.presence.path"))
        }
        return viaPath || scopedProxyTunnel()
    }

    /// Per-interface proxy settings name full-tunnel VPN interfaces. utun is
    /// deliberately not matched here (system services keep utun interfaces).
    static func scopedProxyTunnel() -> Bool {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
              let scoped = settings["__SCOPED__"] as? [String: Any] else { return false }
        return scoped.keys.contains { key in ["ipsec", "ppp", "tun", "tap"].contains { key.hasPrefix($0) } }
    }

    /// The device's country from its reduced-accuracy location, resolved on
    /// Apple's geocoder; nil when location is denied, unavailable or unresolved.
    static func deviceRegion(allowPrompt: Bool) async -> String? {
        guard let location = await OneShotLocator().locate(allowPrompt: allowPrompt) else { return nil }
        if #available(iOS 26.0, macOS 26.0, *) {
            guard let request = MKReverseGeocodingRequest(location: location),
                  let items = try? await request.mapItems else { return nil }
            return items.first?.addressRepresentations?.region?.identifier.uppercased()
        }
        return await withCheckedContinuation { continuation in
            CLGeocoder().reverseGeocodeLocation(location) { placemarks, _ in
                continuation.resume(returning: placemarks?.first?.isoCountryCode?.uppercased())
            }
        }
    }
}

private final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}

/// One reduced-accuracy fix, asking for When-In-Use permission if undecided.
@MainActor
private final class OneShotLocator: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    private var continuation: CheckedContinuation<CLLocation?, Never>?
    private var retained: OneShotLocator?

    private var allowPrompt = true

    func locate(allowPrompt: Bool, timeout: TimeInterval = 20) async -> CLLocation? {
        self.allowPrompt = allowPrompt
        return await withCheckedContinuation { continuation in
            self.continuation = continuation
            retained = self
            manager.delegate = self
            manager.desiredAccuracy = kCLLocationAccuracyReduced
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                self?.finish(nil)
            }
            proceed()
        }
    }

    private func proceed() {
        switch manager.authorizationStatus {
        case .notDetermined:
            if allowPrompt { manager.requestWhenInUseAuthorization() } else { finish(nil) }
        case .denied, .restricted: finish(nil)
        default: manager.requestLocation()
        }
    }

    private func finish(_ location: CLLocation?) {
        guard let continuation else { return }
        self.continuation = nil
        manager.delegate = nil
        continuation.resume(returning: location)
        retained = nil
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            if self.manager.authorizationStatus != .notDetermined { self.proceed() }
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        let last = locations.last
        Task { @MainActor in self.finish(last) }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        Task { @MainActor in self.finish(nil) }
    }
}
