// BrowserApprovalView.swift -- the one approve-a-browser screen for every tenant app
// (Keybox, Theoretical, Informant, Scytale, Pass). A browser signed in to the same
// account asks to register its own leaf; it shows a code and its leaf ("ab12 cd34").
// The person types the code here, checks the leaf matches, and approves: the phone's
// App Attest assertion names that leaf (TenantDevice.approveBrowser). The Android
// twin is BrowserApprovalScreen.kt.

#if canImport(SwiftUI)
import SwiftUI

@available(iOS 17.0, macOS 14.0, *)
public struct BrowserApprovalView: View {
    private let device: TenantDevice
    private let appName: String
    @State private var browsers: [PendingWebSession] = []
    @State private var codes: [String: String] = [:]
    @State private var working: String?
    @State private var message: String?
    @State private var loading = false

    public init(device: TenantDevice, appName: String) {
        self.device = device
        self.appName = appName
    }

    public var body: some View {
        List {
            Section {
                if browsers.isEmpty {
                    Text(loading ? "Looking for browsers…" : "No browser is waiting.")
                        .foregroundStyle(.secondary)
                }
                ForEach(browsers) { browser in
                    row(browser)
                }
            } footer: {
                Text("A browser signed in to your \(appName) account can write only after this phone approves it. Approve only a browser you are using now.")
            }
            if let message {
                Section { Text(message).foregroundStyle(.secondary) }
            }
        }
        .navigationTitle("Browsers")
        .refreshable { await load() }
        .task { await load() }
    }

    @ViewBuilder private func row(_ browser: PendingWebSession) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if let label = browser.commitmentLabel {
                LabeledContent("Browser shows", value: label)
                    .font(.body.monospaced())
            }
            TextField("Code from the browser", text: Binding(
                get: { codes[browser.sessionId] ?? "" },
                set: { codes[browser.sessionId] = String($0.filter(\.isNumber).prefix(2)) }
            ))
            .textContentType(.oneTimeCode)
            #if os(iOS)
            .keyboardType(.numberPad)
            #endif
            .font(.title3.monospaced())
            HStack {
                Button("Approve") { Task { await approve(browser) } }
                    .buttonStyle(.borderedProminent)
                    .disabled((codes[browser.sessionId] ?? "").count != 2 || working != nil)
                Button("Deny", role: .destructive) { Task { await deny(browser) } }
                    .buttonStyle(.bordered)
                    .disabled(working != nil)
                if working == browser.sessionId { ProgressView().padding(.leading, 4) }
            }
        }
        .padding(.vertical, 4)
    }

    private func load() async {
        loading = true
        defer { loading = false }
        do {
            // The phone registers first: only a registered, bound phone can approve.
            try await device.register()
            browsers = try await device.pendingBrowsers()
            message = nil
        } catch {
            message = error.localizedDescription
        }
    }

    private func approve(_ browser: PendingWebSession) async {
        working = browser.sessionId
        defer { working = nil }
        do {
            _ = try await device.approveBrowser(browser, code: codes[browser.sessionId] ?? "")
            message = "Approved. The browser registers itself next."
            browsers.removeAll { $0.sessionId == browser.sessionId }
        } catch {
            message = error.localizedDescription
        }
    }

    private func deny(_ browser: PendingWebSession) async {
        working = browser.sessionId
        defer { working = nil }
        do {
            try await device.denyBrowser(browser)
            browsers.removeAll { $0.sessionId == browser.sessionId }
        } catch {
            message = error.localizedDescription
        }
    }
}
#endif
