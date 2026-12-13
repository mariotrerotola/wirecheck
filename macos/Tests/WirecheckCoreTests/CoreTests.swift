import XCTest
@testable import WirecheckCore

final class CoreTests: XCTestCase {
    // Shape of `wirecheck show <id> --json` (synthetic values).
    let detailJSON = """
    {
      "tool": "claude-code 2.1.314", "mode": "quick", "schema": 2, "requests": 12,
      "hosts": ["api.anthropic.com", "mcp.example.com"],
      "by_class": {
        "telemetry": {"api.anthropic.com /api/event_logging/v2/batch": 3},
        "model_api": {"api.anthropic.com /v1/messages": 5},
        "mcp": {"mcp.example.com /mcp": 2}
      },
      "endpoints": {}, "searched": {}, "model_calls": [], "incomplete": {}, "ws_models": {},
      "tls_failed": {}, "local": [], "accounting": {}, "network": {},
      "findings": [
        {"rule": "file.sent", "destination": "api.anthropic.com /v1/messages", "severity": "medium",
         "preview": "calc.py (100% of lines)", "where": "body", "class": "model_api", "count": 2},
        {"rule": "file.sent", "destination": "mcp.example.com /mcp", "severity": "high",
         "preview": "calc.py (40% of lines)", "where": "body", "class": "mcp", "count": 1}
      ],
      "warnings": [
        {"rule": "file.sent", "destination": "mcp.example.com /mcp", "severity": "high",
         "preview": "calc.py (40% of lines)", "where": "body", "class": "mcp", "count": 1,
         "reason": "left for mcp.example.com, not a claude-code host"}
      ],
      "bypass": [{"pid": 42, "command": "node server.js --access-token <secret>", "remote": "203.0.113.7:443"}],
      "meta": {"command": "claude", "controls": ["DISABLE_TELEMETRY"], "started": 1797100000.0, "mode": "quick"}
    }
    """

    func testDecodesDetailAndGroupsDestinationsByPurpose() throws {
        let d = try JSONDecoder().decode(SessionDetail.self, from: Data(detailJSON.utf8))
        XCTAssertEqual(d.findings.count, 2)
        XCTAssertEqual(d.warnings.first?.host, "mcp.example.com")
        XCTAssertEqual(d.warnings.first?.location, "body")
        XCTAssertEqual(d.warnings.first?.dataLabel, "File from your project")
        XCTAssertEqual(d.bypass.first?.remote, "203.0.113.7:443")
        XCTAssertEqual(d.purposes.map(\.purpose), ["model_api", "mcp", "telemetry"])
        XCTAssertEqual(d.meta.controls ?? [], ["DISABLE_TELEMETRY"])
    }

    func testDetailWithoutWarningsKeyStillDecodes() throws {
        let json = #"{"tool": "codex_exec 0.177.1", "mode": "strict"}"#
        let d = try JSONDecoder().decode(SessionDetail.self, from: Data(json.utf8))
        XCTAssertTrue(d.warnings.isEmpty && d.findings.isEmpty && d.bypass.isEmpty)
    }

    func testDataLabels() {
        func f(_ rule: String, _ dest: String = "h /p") -> Finding {
            Finding(rule: rule, destination: dest, severity: "low", preview: nil, location: nil,
                    encoding: nil, count: nil, purpose: nil, reason: nil)
        }
        XCTAssertEqual(f("secret.aws_key").dataLabel, "Secret (aws_key)")
        XCTAssertEqual(f("identity.os_user").dataLabel, "OS user name")
        XCTAssertEqual(f("x", "hostonly").path, "")
        XCTAssertEqual(f("x").path, "/p")
    }

    func testSessionRowsAndLiveness() throws {
        let json = """
        [{"id": "a", "mode": "quick", "tool": "claude-code 2.1.314", "started": 1797100000.0,
          "finished": false, "requests": 3, "findings": 1, "warnings": 0, "bypass": 0}]
        """
        let rows = try JSONDecoder().decode([SessionRow].self, from: Data(json.utf8))
        let start = Date(timeIntervalSince1970: 1797100000)
        XCTAssertTrue(rows[0].isLive(now: start.addingTimeInterval(60)))
        XCTAssertFalse(rows[0].isLive(now: start.addingTimeInterval(3600)))  // no writes for an hour: dead
        let busy = SessionRow(id: "b", mode: "quick", tool: "t", started: 1797100000, finished: false,
                              updated: 1797100000 + 7200, requests: 1, findings: 0, warnings: 0, bypass: 0)
        XCTAssertTrue(busy.isLive(now: start.addingTimeInterval(7200 + 60)))  // long session still writing
    }

    func testWarningTrackerNotifiesOnlyOnIncreasesAfterFirstSnapshot() {
        func row(_ id: String, _ w: Int) -> SessionRow {
            SessionRow(id: id, mode: "quick", tool: "t", started: nil, finished: true,
                       requests: 1, findings: 1, warnings: w, bypass: 0)
        }
        var t = WarningTracker()
        XCTAssertTrue(t.update([row("old", 3)]).isEmpty)  // history is not replayed
        XCTAssertTrue(t.update([row("old", 3)]).isEmpty)
        XCTAssertEqual(t.update([row("old", 3), row("new", 1)]).map(\.id), ["new"])
        XCTAssertEqual(t.update([row("old", 4), row("new", 1)]).map(\.id), ["old"])
    }

    func testWrapperScriptAndInstalledAgents() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let s = Wrapper.script(engine: "/opt/it's/wirecheck", agents: ["claude", "rm"])
        XCTAssertTrue(s.contains("claude() {"))
        XCTAssertFalse(s.contains("rm() {"))  // only supported agents
        XCTAssertTrue(s.contains("'/opt/it'\\''s/wirecheck' run --quiet -- claude \"$@\""))
        XCTAssertTrue(s.contains("WIRECHECK_OFF"))
        XCTAssertEqual(Wrapper.installed(home: home), [])
        try Wrapper.write(engine: "/x/wirecheck", agents: ["claude", "codex"], home: home)
        XCTAssertEqual(Wrapper.installed(home: home), ["claude", "codex"])
        try Wrapper.write(engine: "/x/wirecheck", agents: [], home: home)
        XCTAssertFalse(FileManager.default.fileExists(atPath: Wrapper.file(home: home).path))
        XCTAssertTrue(Wrapper.sourceLine(home: home).contains(".wirecheck/shell/wirecheck.sh"))
    }

    func testEngineLocateUsesExplicitPathAndReportsWhereItLooked() throws {
        let home = URL(fileURLWithPath: "/nonexistent-home")
        XCTAssertEqual(try Engine.locate(explicit: "/bin/echo", bundled: nil, home: home).executable.path, "/bin/echo")
        XCTAssertThrowsError(try Engine.locate(explicit: "/nope/wirecheck", bundled: nil, home: home)) { e in
            XCTAssertTrue("\(e)".contains("/nope/wirecheck"))
        }
    }

    func testEngineRunReturnsStdoutAndFailsOnNonZeroExit() throws {
        let echo = Engine(executable: URL(fileURLWithPath: "/bin/echo"))
        XCTAssertEqual(String(decoding: try echo.run(["hi"]), as: UTF8.self), "hi\n")
        let f = Engine(executable: URL(fileURLWithPath: "/usr/bin/false"))
        XCTAssertThrowsError(try f.run([]))
    }
}
