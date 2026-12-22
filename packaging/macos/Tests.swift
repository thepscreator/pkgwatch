import Foundation

@main
struct Tests {
    static func main() throws {
        if CommandLine.arguments.contains("--test-schedule") {
            let test = ScanSchedule(label:"org.pkgwatch.test.\(getpid())",
                plist:FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".plist").path)
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!-- pkgwatch-managed: schedule v1 every=6h offset=0m -->
            <plist version="1.0"><dict>
            <key>Label</key><string>\(test.label)</string>
            <key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
            <key>RunAtLoad</key><true/>
            <key>StartInterval</key><integer>21600</integer>
            </dict></plist>
            """
            let url = URL(fileURLWithPath:test.plist)
            try plist.write(to:url,atomically:true,encoding:.utf8)
            defer {
                let domain = "gui/\(getuid())/" + test.label
                _ = try? Local.run("/bin/launchctl",["bootout",domain])
                _ = try? Local.run("/bin/launchctl",["enable",domain])
                try? FileManager.default.removeItem(at:url)
            }
            let start = try test.toggle(from:.unloaded)
            let pause = try test.toggle(from:start)
            precondition(start == .active && pause == .paused)
            for choice in [ScanSchedule.Frequency.daily, .sixHours, .weekly] {
                try test.change(to:choice, from:pause)
                let saved = try test.frequency()
                let state = try test.read()
                precondition(saved == choice && state == .paused)
            }
            do { _ = try test.toggle(from:.active); fatalError("Accepted stale state") } catch is Failure {}
            let resume = try test.toggle(from:pause)
            precondition(resume == .active)
            func verify(_ seconds:Int) throws {
                let info = try Local.run("/bin/launchctl",["print","gui/\(getuid())/"+test.label])
                guard String(decoding:info,as:UTF8.self).contains("run interval = \(seconds) seconds")
                else { throw Failure("Unexpected launchd interval") }
            }
            try verify(604800)
            try test.change(to:.daily, from:resume)
            try verify(86400)
            try test.change(to:.sixHours, from:resume)
            try verify(21600)
            print("Schedule tests passed")
        }
        if CommandLine.arguments.contains("--schedule-status") {
            print(try ScanSchedule.scanner.read().action)
            print(try ScanSchedule.scanner.frequency().title)
        }
        let prefix = Local.prefix
        func validate(_ version:String, _ target:String?) throws -> Offer? {
            let row = RuntimeReport.Install(source:"Homebrew node",root:prefix+"/Cellar/node/"+version,version:version,checked:true,homebrew_update:target)
            return try Offer.select(RuntimeReport(data:[row],warnings:[]),prefix:prefix)
        }
        let offer = try validate("26.15.0","26.15.2")!
        let none = try validate("26.15.2",nil)
        precondition(none == nil)
        for target in ["27.0.0","26.15.0","26.14.0","26.15.2-beta","26.15.2;bad"] {
            do { _ = try validate("26.15.0",target); fatalError("accepted invalid offer") } catch is Failure {}
        }
        let formula = #"{"formulae":[{"tap":"homebrew/core","name":"node","linked_keg":"26.15.0","pinned":false,"versions":{"stable":"26.15.2"}}]}"#
        try offer.verifyFormula(Data(formula.utf8))
        for (key,value) in [("false","true"),("26.15.2","26.15.3"),("homebrew/core","other"),("26.15.0","26.15.1")] {
            do {
                try offer.verifyFormula(Data(formula.replacingOccurrences(of:key,with:value).utf8))
                fatalError("accepted changed Homebrew metadata")
            } catch is Failure {}
        }
        print("Offer and formula safeguards passed")
        if CommandLine.arguments.contains("--live") {
            guard let current = try Local.check(online:true) else { print("No pending release"); return }
            try current.verifyFormula(Local.run(Local.brew,["info","--json=v2","--formula","node"]))
            print("Verified offer", current.current, "->", current.target)
            print(String(decoding:try Local.run(Local.brew,["upgrade","--dry-run","--formula","node"]),as:UTF8.self))
        }
    }
}
