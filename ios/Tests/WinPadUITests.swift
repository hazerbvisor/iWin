import XCTest

final class WinPadUITests: XCTestCase {
    @MainActor
    func testBundledPrograms() {
        let app = XCUIApplication()
        app.launch()
        runSamples(in: app, mode: "run.interpreted")
        app.switches["mode.compiled"].tap()
        runSamples(in: app, mode: "run.compiled")
    }

    @MainActor
    func testOriginalInputReplay() {
        let app = XCUIApplication()
        app.launch()
        runInput(in: app, key: "A", mode: "run.interpreted", xFraction: 0.2, yFraction: 0.7)
        app.switches["mode.compiled"].tap()
        runInput(in: app, key: "B", mode: "run.compiled", xFraction: 0.8, yFraction: 0.3)
    }

    @MainActor
    private func runInput(in app: XCUIApplication, key: String, mode: String,
                          xFraction: CGFloat, yFraction: CGFloat) {
        let picker = app.segmentedControls["input.key"]
        XCTAssertTrue(picker.waitForExistence(timeout: 10))
        picker.buttons[key].tap()

        let x = app.sliders["input.x"]
        let y = app.sliders["input.y"]
        XCTAssertTrue(x.waitForExistence(timeout: 10))
        XCTAssertTrue(y.waitForExistence(timeout: 10))
        x.adjust(toNormalizedSliderPosition: xFraction)
        y.adjust(toNormalizedSliderPosition: yFraction)

        let action = app.buttons["run.input"]
        XCTAssertTrue(action.waitForExistence(timeout: 10))
        action.tap()
        let name = app.descendants(matching: .any)["run.finished"]
        let done = NSPredicate(format: "exists == true AND label CONTAINS %@ AND label CONTAINS %@", "input-root.exe", key)
        let transition = XCTNSPredicateExpectation(predicate: done, object: name)
        XCTAssertEqual(XCTWaiter.wait(for: [transition], timeout: 30), .completed)
        XCTAssertTrue(app.staticTexts[mode].waitForExistence(timeout: 10))
        let report = app.staticTexts["run.report"]
        XCTAssertTrue(report.waitForExistence(timeout: 10))
        XCTAssertTrue(report.label.contains("Exit code 0"), report.label)
        XCTAssertTrue(app.images["run.frame"].waitForExistence(timeout: 10))
    }

    @MainActor
    private func runSamples(in app: XCUIApplication, mode: String) {
        for (sample, expected) in [
            ("hello", "Hello from Windows ARM64!"),
            ("services", "File, registry, thread and NT checks passed."),
            ("draw", "Exit code 0"),
            ("linked", "Guest DLL returned 42."),
            ("attach", "DLL process attach: 17 -> 42."),
            ("tls", "Static TLS callbacks: 29 + 13 = 42."),
            ("delay", "Delay import cached: 42, 43."),
            ("bound", "Bound reservation cached: 42, 43; guest headers OK.")
        ] {
            let action = app.buttons["run." + sample]
            XCTAssertTrue(action.waitForExistence(timeout: 10))
            action.tap()
            let name = app.descendants(matching: .any)["run.finished"]
            let names = ["linked": "client.exe", "attach": "attach-root.exe", "tls": "tls-linked.exe", "delay": "delay-client.exe", "bound": "bound-client.exe"]
            let executable = names[sample] ?? sample + ".exe"
            let done = NSPredicate(format: "exists == true AND label CONTAINS %@", executable)
            let transition = XCTNSPredicateExpectation(predicate: done, object: name)
            XCTAssertEqual(XCTWaiter.wait(for: [transition], timeout: 30), .completed)
            let interpreterOnly = sample == "delay" || sample == "bound"
            let expectedMode = interpreterOnly ? "run.interpreted" : mode
            XCTAssertTrue(app.staticTexts[expectedMode].waitForExistence(timeout: 10))
            let report = app.staticTexts["run.report"]
            XCTAssertTrue(report.waitForExistence(timeout: 10))
            XCTAssertTrue(report.label.contains(expected), report.label)
            XCTAssertTrue(report.label.contains("Exit code 0"), report.label)
            if interpreterOnly {
                let expectedSteps = sample == "delay" ? 126 : 178
                XCTAssertTrue(report.label.contains("\(expectedSteps) Interpreter steps"), report.label)
                XCTAssertTrue(report.label.contains("LoadLibraryA × 1"), report.label)
                XCTAssertTrue(report.label.contains("GetProcAddress × 1"), report.label)
            }
            if sample == "draw" {
                XCTAssertTrue(app.images["run.frame"].waitForExistence(timeout: 10))
            }
        }
    }
}
