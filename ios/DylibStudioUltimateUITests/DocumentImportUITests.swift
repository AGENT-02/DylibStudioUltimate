import XCTest

final class DocumentImportUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments.append("--ui-testing-import-fixtures")
        app.launch()
    }

    func testDocumentPickerCancellationReturnsToWorkspace() {
        presentDocumentPicker()
        let cancelButton = app.buttons["Cancel"]
        XCTAssertTrue(cancelButton.waitForExistence(timeout: 10))
        cancelButton.tap()
        XCTAssertTrue(app.buttons["importBinaryButton"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["importBinaryButton"].isEnabled)
    }

    func testInvalidSelectionShowsActionableError() {
        presentDocumentPicker()
        selectFixture(named: "invalid-binary.txt")

        let error = app.descendants(matching: .any)
            .matching(identifier: "importError")
            .firstMatch
        XCTAssertTrue(error.waitForExistence(timeout: 20))
        XCTAssertTrue(error.label.localizedCaseInsensitiveContains("Mach-O"))
        XCTAssertTrue(app.buttons["importBinaryButton"].isEnabled)
    }

    func testSelectingTheSameBinaryTwiceCreatesTwoProjects() {
        importAppExecutable()
        waitForImportToFinish(expectedProjectCount: 1)

        importAppExecutable()
        waitForImportToFinish(expectedProjectCount: 2)
    }

    private func importAppExecutable() {
        presentDocumentPicker()
        selectFixture(named: "DylibStudioUltimate")
    }

    private func presentDocumentPicker() {
        let importButton = app.buttons["importBinaryButton"]
        XCTAssertTrue(importButton.waitForExistence(timeout: 10))
        importButton.tap()
        XCTAssertTrue(app.buttons["Cancel"].waitForExistence(timeout: 10))
    }

    private func selectFixture(named filename: String) {
        let fixtureFolder = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS[c] %@", "ImportFixtures"))
            .firstMatch
        if !fixtureFolder.waitForExistence(timeout: 3) {
            let browseButton = app.buttons["Browse"]
            if browseButton.exists { browseButton.tap() }

            let localStorage = app.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS[c] %@", "On My iPhone"))
                .firstMatch
            XCTAssertTrue(localStorage.waitForExistence(timeout: 10))
            localStorage.tap()

            let appDocuments = app.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS[c] %@", "Dylib Studio"))
                .firstMatch
            XCTAssertTrue(appDocuments.waitForExistence(timeout: 10))
            appDocuments.tap()
        } else {
            fixtureFolder.tap()
        }

        let fixture = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS[c] %@", filename))
            .firstMatch
        XCTAssertTrue(fixture.waitForExistence(timeout: 10))
        fixture.tap()
    }

    private func waitForImportToFinish(expectedProjectCount: Int) {
        let importButton = app.buttons["importBinaryButton"]
        let stage = app.staticTexts["importStage"]
        XCTAssertTrue(stage.waitForExistence(timeout: 10))
        let finished = XCTNSPredicateExpectation(
            predicate: NSPredicate { _, _ in
                importButton.exists &&
                    importButton.isEnabled &&
                    self.importedProjectCount() >= expectedProjectCount
            },
            object: nil
        )
        XCTAssertEqual(XCTWaiter.wait(for: [finished], timeout: 120), .completed)
    }

    private func importedProjectCount() -> Int {
        app.buttons.matching(
            NSPredicate(format: "identifier BEGINSWITH %@", "importedProject-")
        ).count
    }
}
