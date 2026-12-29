
import XCTest

final class WinPadUITests: XCTestCase {
    @MainActor
    func testBundledPrograms() {
        let app = XCUIApplication()
        app.launch()
        runSamples(in: app, mode: "run.interpreted")
        selectMode("AOT", in: app)
        runSamples(in: app, mode: "run.compiled")
        selectMode("Block interpreter", in: app)
        runSamples(in: app, mode: "run.block")
    }

    @MainActor
    func testOriginalInputReplay() {
        let app = XCUIApplication()
        app.launch()
        runInput(in: app, key: "A", mode: "run.interpreted", xFraction: 0.2, yFraction: 0.7)
        selectMode("AOT", in: app)
        runInput(in: app, key: "B", mode: "run.compiled", xFraction: 0.8, yFraction: 0.3)
        selectMode("Block interpreter", in: app)
        runInput(in: app, key: "A", mode: "run.block", xFraction: 0.2, yFraction: 0.7)
    }

    @MainActor
    func testRuntimeStatusAndSampleMode() {
        let app = XCUIApplication()
        app.launch()
        let scroll = runtimeScroll(in: app)
        let jit = app.staticTexts["runtime.jit.status"]
        let selected = app.staticTexts["runtime.mode.selected"]
        for (option, status) in [
            ("Interpreter", "Interpreter"),
            ("AOT", "Precompiled samples (AOT)"),
            ("Block interpreter", "Block interpreter"),
            ("Hybrid", "Hybrid")
        ] {
            selectMode(option, in: app)
            reveal(jit, in: scroll)
            XCTAssertEqual(jit.label, "No native JIT run yet")
            reveal(selected, in: scroll)
            XCTAssertEqual(selected.label, status)
        }
        XCTAssertFalse(app.staticTexts["runtime.mode.actual"].exists)
    }

    @MainActor
    private func selectMode(_ label: String, in app: XCUIApplication) {
        let scroll = runtimeScroll(in: app)
        let segmented = app.segmentedControls["mode.selector"]
        if segmented.exists {
            reveal(segmented, in: scroll)
            segmented.buttons[label].tap()
        } else {
            let menu = app.descendants(matching: .any).matching(identifier: "mode.selector").firstMatch
            reveal(menu, in: scroll)
            menu.tap()
            app.buttons[label].firstMatch.tap()
        }
    }

    @MainActor
    private func runInput(in app: XCUIApplication, key: String, mode: String,
                          xFraction: CGFloat, yFraction: CGFloat) {
        let picker = app.segmentedControls["input.key"]
        reveal(picker, in: runtimeScroll(in: app))
        picker.buttons[key].tap()

        let x = app.sliders["input.x"]
        let y = app.sliders["input.y"]
        reveal(x, in: runtimeScroll(in: app))
        x.adjust(toNormalizedSliderPosition: xFraction)
        reveal(y, in: runtimeScroll(in: app))
        y.adjust(toNormalizedSliderPosition: yFraction)

        let action = app.buttons["run.input"]
        reveal(action, in: runtimeScroll(in: app))
        action.tap()
        let name = app.descendants(matching: .any)["run.finished"]
        let done = NSPredicate(format: "exists == true AND label CONTAINS %@ AND label CONTAINS %@", "input-root.exe", key)
        let transition = XCTNSPredicateExpectation(predicate: done, object: name)
        XCTAssertEqual(XCTWaiter.wait(for: [transition], timeout: 30), .completed)
        reveal(name, in: runtimeScroll(in: app))
        XCTAssertTrue(app.staticTexts[mode].waitForExistence(timeout: 10))
        let report = app.staticTexts["run.report"]
        XCTAssertTrue(report.waitForExistence(timeout: 10))
        XCTAssertTrue(report.label.contains("Exit code 0"), report.label)
        if mode == "run.block" {
            XCTAssertTrue(report.label.contains("Portable blocks"), report.label)
            XCTAssertTrue(report.label.contains("Portable block dispatches"), report.label)
            XCTAssertTrue(report.label.contains("(no native JIT)"), report.label)
        }
        reveal(app.images["run.frame"], in: runtimeScroll(in: app))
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
            reveal(action, in: runtimeScroll(in: app))
            action.tap()
            let name = app.descendants(matching: .any)["run.finished"]
            let names = ["linked": "client.exe", "attach": "attach-root.exe", "tls": "tls-linked.exe", "delay": "delay-client.exe", "bound": "bound-client.exe"]
            let executable = names[sample] ?? sample + ".exe"
            let done = NSPredicate(format: "exists == true AND label CONTAINS %@", executable)
            let transition = XCTNSPredicateExpectation(predicate: done, object: name)
            XCTAssertEqual(XCTWaiter.wait(for: [transition], timeout: 30), .completed)
            reveal(name, in: runtimeScroll(in: app))
            let interpreterOnly = sample == "delay" || sample == "bound"
            let expectedMode = interpreterOnly ? "run.interpreted" : mode
            XCTAssertTrue(app.staticTexts[expectedMode].waitForExistence(timeout: 10))
            let report = app.staticTexts["run.report"]
            XCTAssertTrue(report.waitForExistence(timeout: 10))
            XCTAssertTrue(report.label.contains(expected), report.label)
            XCTAssertTrue(report.label.contains("Exit code 0"), report.label)
            if expectedMode == "run.block" {
                XCTAssertTrue(report.label.contains("Portable blocks"), report.label)
                XCTAssertTrue(report.label.contains("Portable block dispatches"), report.label)
                XCTAssertTrue(report.label.contains("(no native JIT)"), report.label)
            }
            if interpreterOnly {
                let expectedSteps = sample == "delay" ? 126 : 178
                XCTAssertTrue(report.label.contains("\(expectedSteps) Interpreter steps"), report.label)
                XCTAssertTrue(report.label.contains("LoadLibraryA × 1"), report.label)
                XCTAssertTrue(report.label.contains("GetProcAddress × 1"), report.label)
            }
            if sample == "draw" {
                reveal(app.images["run.frame"], in: runtimeScroll(in: app))
                XCTAssertTrue(app.images["run.frame"].waitForExistence(timeout: 10))
            }
            if sample == "delay" && mode == "run.block" {
                // Interpreter-only controls must not be mislabeled as Block interpreter.
                let actual = app.staticTexts["runtime.mode.actual"]
                reveal(actual, in: runtimeScroll(in: app))
                XCTAssertEqual(actual.label, "Last run: Interpreter")
                let selected = app.staticTexts["runtime.mode.selected"]
                reveal(selected, in: runtimeScroll(in: app))
                XCTAssertEqual(selected.label, "Block interpreter")
            }
        }
    }

    @MainActor
    func testRuntimeFilePickerCanCancel() {
        let app = XCUIApplication()
        app.launch()
        let open = app.buttons["run.open"]
        reveal(open, in: runtimeScroll(in: app))
        open.tap()
        cancelFilePicker(in: app)
        reveal(open, in: runtimeScroll(in: app))
        XCTAssertTrue(open.isEnabled)
        XCTAssertFalse(app.descendants(matching: .any)["run.error"].exists)
        XCTAssertFalse(app.descendants(matching: .any)["run.finished"].exists)
    }

    @MainActor
    func testMediaRejectsInvalidHash() {
        let app = XCUIApplication()
        app.launch()
        openMedia(in: app)

        let scroll = mediaScroll(in: app)
        let hash = app.descendants(matching: .any).matching(identifier: "media.hash").firstMatch
        reveal(hash, in: scroll)
        hash.tap()
        hash.typeText("abc")
        dismissMediaKeyboard(in: app)

        let invalidHash = app.staticTexts["media.hash.invalid"]
        reveal(invalidHash, in: scroll)
        XCTAssertTrue(invalidHash.exists)

        let download = app.buttons["media.download"]
        let importFile = app.buttons["media.import"]
        reveal(download, in: scroll, mustHit: false)
        XCTAssertFalse(download.isEnabled)
        reveal(importFile, in: scroll, mustHit: false)
        XCTAssertFalse(importFile.isEnabled)
    }

    @MainActor
    func testMediaRejectsInvalidLinkAndFilePickerCanCancel() {
        let app = XCUIApplication()
        app.launch()
        openMedia(in: app)
        let scroll = mediaScroll(in: app)
        let hash = app.descendants(matching: .any).matching(identifier: "media.hash").firstMatch
        reveal(hash, in: scroll)
        hash.tap()
        hash.typeText(String(repeating: "a", count: 64))
        dismissMediaKeyboard(in: app)

        let download = app.buttons["media.download"]
        let importFile = app.buttons["media.import"]
        let link = app.descendants(matching: .any).matching(identifier: "media.link").firstMatch
        reveal(link, in: scroll)
        link.tap()
        // An illustrative, non-Microsoft URL must never trigger a download.
        link.typeText("https://example.com/windows.iso")
        dismissMediaKeyboard(in: app)
        let invalidLink = app.staticTexts["media.link.invalid"]
        reveal(invalidLink, in: scroll)
        XCTAssertTrue(invalidLink.exists)
        reveal(download, in: scroll, mustHit: false)
        XCTAssertFalse(download.isEnabled)

        reveal(importFile, in: scroll)
        XCTAssertTrue(importFile.isEnabled)
        importFile.tap()
        cancelFilePicker(in: app)
        reveal(importFile, in: scroll)
        XCTAssertTrue(importFile.isEnabled)
        XCTAssertFalse(app.descendants(matching: .any)["media.transfer.progress"].exists)
    }

    @MainActor
    func testMediaDestructiveConfirmationsCanCancel() {
        let app = XCUIApplication()
        app.launch()
        openMedia(in: app)
        let scroll = mediaScroll(in: app)

        let hash = app.descendants(matching: .any).matching(identifier: "media.hash").firstMatch
        reveal(hash, in: scroll)
        hash.tap()
        hash.typeText(String(repeating: "b", count: 64))
        dismissMediaKeyboard(in: app)

        let discard = app.buttons["media.discard"]
        reveal(discard, in: scroll)
        discard.tap()
        cancelAlert(in: app, id: "media.discard.cancel")
        reveal(discard, in: scroll)
        XCTAssertTrue(discard.isEnabled)

        let clear = app.buttons["media.clear"]
        reveal(clear, in: scroll)
        clear.tap()
        cancelAlert(in: app, id: "media.clear.cancel")
        reveal(clear, in: scroll)
        XCTAssertTrue(clear.isEnabled)
        XCTAssertFalse(app.descendants(matching: .any)["media.maintenance.progress"].exists)
    }

    @MainActor
    private func openMedia(in app: XCUIApplication) {
        let classicTab = app.tabBars.buttons["Windows media"].firstMatch
        let tab = classicTab.exists ? classicTab : app.buttons["Windows media"].firstMatch
        XCTAssertTrue(tab.waitForExistence(timeout: 10))
        tab.tap()
    }

    @MainActor
    private func runtimeScroll(in app: XCUIApplication) -> XCUIElement {
        let named = app.scrollViews["runtime.scroll"]
        if named.exists { return named }
        let first = app.scrollViews.firstMatch
        return first.exists ? first : app
    }

    @MainActor
    private func mediaScroll(in app: XCUIApplication) -> XCUIElement {
        let candidates = [app.collectionViews["media.form"], app.tables["media.form"],
                          app.scrollViews["media.form"], app.collectionViews.firstMatch,
                          app.tables.firstMatch, app.scrollViews.firstMatch]
        return candidates.first(where: { $0.exists }) ?? app
    }

    @MainActor
    private func reveal(_ element: XCUIElement, in container: XCUIElement, mustHit: Bool = true,
                        file: StaticString = #filePath, line: UInt = #line) {
        func found() -> Bool { element.exists && (!mustHit || element.isHittable) }
        if found() { return }
        // Search both directions: result checks and controls are in a shared scroll view.
        for _ in 0..<6 {
            container.swipeDown()
            if found() { return }
        }
        for _ in 0..<6 {
            container.swipeUp()
            if found() { return }
        }
        XCTAssertTrue(found(), "Unable to reveal \(element)", file: file, line: line)
    }

    @MainActor
    private func dismissMediaKeyboard(in app: XCUIApplication) {
        let done = app.buttons["media.keyboard.done"].firstMatch
        if done.exists && done.isHittable { done.tap() }
    }

    @MainActor
    private func cancelFilePicker(in app: XCUIApplication) {
        let cancel = app.buttons["Cancel"].firstMatch
        guard cancel.waitForExistence(timeout: 10) else {
            XCTFail("The system Files picker did not expose its Cancel button.")
            return
        }
        cancel.tap()
    }

    @MainActor
    private func cancelAlert(in app: XCUIApplication, id: String) {
        let alert = app.alerts.firstMatch
        guard alert.waitForExistence(timeout: 10) else {
            XCTFail("The confirmation alert did not appear.")
            return
        }
        let named = alert.buttons[id]
        let cancel = named.exists ? named : alert.buttons["Cancel"]
        XCTAssertTrue(cancel.exists)
        cancel.tap()
    }
}
