import XCTest
@testable import ShywareSDK

final class DeviceIntegrityTests: XCTestCase {
    func testCleanDeviceReportsNothing() {
        let signals = DeviceIntegrity.signals(fileExists: { _ in false },
                                              loadedImages: { ["/usr/lib/libSystem.B.dylib", "/private/var/containers/Bundle/Application/X/App.app/App"] },
                                              environment: [:], sandboxWritable: { false })
        XCTAssertEqual(signals, [])
    }

    func testTweakSignalsAreNamedNotDetailed() {
        let signals = DeviceIntegrity.signals(fileExists: { $0 == "/var/jb" },
                                              loadedImages: { ["/usr/lib/TweakInject.dylib", "/var/jb/usr/lib/libellekit.dylib", "/x/FridaGadget.dylib"] },
                                              environment: ["DYLD_INSERT_LIBRARIES": "/x"], sandboxWritable: { true })
        XCTAssertEqual(signals, ["dylib:ellekit", "dylib:frida", "dylib:tweakinject", "env:dyld_insert_libraries",
                                 "file:/var/jb", "sandbox:writable"])
    }

    func testTextHashIsStableWithinAProcess() throws {
        let first = try XCTUnwrap(DeviceIntegrity.mainTextHash())
        XCTAssertEqual(first.count, 64)
        XCTAssertEqual(first, DeviceIntegrity.mainTextHash())
    }

    func testReportWireNamesMatchTheRelay() throws {
        let report = DeviceIntegrityReport(build: "1.0(5)", textHash: "ab", signals: ["dylib:frida"])
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        XCTAssertEqual(String(decoding: try encoder.encode(report), as: UTF8.self),
                       #"{"build":"1.0(5)","signals":["dylib:frida"],"text_hash":"ab"}"#)
    }
}
