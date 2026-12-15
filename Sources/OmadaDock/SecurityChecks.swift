import Foundation

/// A security check result.
struct Finding: Identifiable {
    enum Check: String {
        case firmware = "Firmware", vendor = "Vendors", devices = "Devices", wifi = "Wi-Fi"
        var title: String { rawValue }
    }
    enum Severity: Int, Comparable {
        case info = 0, low, medium, high
        static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
        var label: String { ["info", "low", "medium", "high"][rawValue] }
    }
    let id = UUID()
    let check: Check
    let severity: Severity
    let title: String
    let detail: String
    var url: URL? = nil

    var asJSON: JSON {
        ["check": check.rawValue, "severity": severity.label, "title": title, "detail": detail]
    }
}

// MARK: - Client history (for the "new devices" check)

/// Remembers the MAC addresses seen, to spot new devices. Saved in Application Support/OmadaDock.
struct ClientHistory: Codable {
    struct Entry: Codable { var firstSeen: Date; var lastSeen: Date; var name: String }
    var baselineAt: Date?
    var clients: [String: Entry] = [:]

    static var fileURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("OmadaDock", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("clients.json")
    }

    static func load() -> ClientHistory {
        guard let d = try? Data(contentsOf: fileURL),
              let h = try? JSONDecoder.iso.decode(ClientHistory.self, from: d) else { return ClientHistory() }
        return h
    }

    func save() {
        if let d = try? JSONEncoder.iso.encode(self) { try? d.write(to: Self.fileURL, options: .atomic) }
    }

    /// Updates the history; the first run is the baseline (no device is reported as new).
    mutating func update(with clients: [JSON], now: Date = Date()) {
        for c in clients {
            guard let mac = (c["mac"] as? String)?.uppercased() else { continue }
            let name = SecurityChecks.displayName(c)
            if var e = self.clients[mac] { e.lastSeen = now; e.name = name; self.clients[mac] = e }
            else { self.clients[mac] = Entry(firstSeen: now, lastSeen: now, name: name) }
        }
        if baselineAt == nil { baselineAt = now }
    }
}

extension JSONDecoder { static let iso: JSONDecoder = { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }() }
extension JSONEncoder { static let iso: JSONEncoder = { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = .prettyPrinted; return e }() }

// MARK: - Checks

enum SecurityChecks {
    /// `label` decides how a client or device is shown (real name in the menu, pseudonym for the AI).
    static func run(snapshot: NetworkSnapshot, intel: RedPillFeed.Result, history: ClientHistory,
                    label: (JSON) -> String = displayName) -> [Finding] {
        let devices = snapshot.sites.flatMap(\.devices)
        let clients = snapshot.sites.flatMap(\.clients)
        let ssids = snapshot.sites.flatMap(\.ssids)
        var out: [Finding] = []
        out += firmware(devices: devices, threats: intel.matches, label: label)
        out += vendors(clients: clients, intel: intel)
        out += newDevices(clients: clients, history: history, label: label)
        out += wifi(ssids: ssids)
        return out.sorted { $0.severity != $1.severity ? $0.severity > $1.severity : $0.check.rawValue < $1.check.rawValue }
    }

    static func displayName(_ x: JSON) -> String {
        for k in ["name", "hostName", "systemName"] {
            if let s = x[k] as? String, !s.isEmpty, s.uppercased() != (x["mac"] as? String)?.uppercased() { return s }
        }
        return x["mac"] as? String ?? "?"
    }

    // 1. Omada device firmware against Red Pill vulnerabilities
    static func firmware(devices: [JSON], threats: [Threat], label: (JSON) -> String) -> [Finding] {
        var out: [Finding] = []
        for d in devices {
            let model = d["model"] as? String ?? d["showModel"] as? String ?? "?"
            let fw = d["firmwareVersion"] as? String ?? d["version"] as? String ?? ""
            let name = "\(label(d)) (\(model), firmware \(fw.isEmpty ? "?" : fw))"
            if d["needUpgrade"] as? Bool == true || (d["fwDownload"] as? Bool == true) {
                out.append(Finding(check: .firmware, severity: .medium, title: "Firmware update available",
                                   detail: "\(name): the controller reports a newer firmware."))
            }
            for t in threats where t.kind != "Advisory" {
                let isModel = model.range(of: t.matchedTerm, options: .caseInsensitive) != nil
                let isVendor = ["TP-Link", "TPLink", "Omada"].contains { $0.caseInsensitiveCompare(t.matchedTerm) == .orderedSame }
                guard isModel || isVendor else { continue }
                let text = t.title + " " + t.detail
                switch versionVerdict(firmware: fw, text: text) {
                case .vulnerable(let bound):
                    out.append(Finding(check: .firmware, severity: .high, title: "\(t.id): vulnerable firmware",
                                       detail: "\(name) is below the fixed version (\(bound)). \(t.severity).", url: t.url))
                case .patched(let bound):
                    out.append(Finding(check: .firmware, severity: .info, title: "\(t.id): already fixed",
                                       detail: "\(name) is at version \(bound) or later.", url: t.url))
                case .unknown:
                    out.append(Finding(check: .firmware, severity: isModel ? .high : .medium,
                                       title: "\(t.id): to verify",
                                       detail: "\(isModel ? "Names the model" : "Concerns TP-Link/Omada") of \(name); the affected version is not stated clearly. \(t.severity).",
                                       url: t.url))
                }
            }
        }
        return out
    }

    enum Verdict { case vulnerable(String), patched(String), unknown }

    /// Looks for "before/prior to X" (vulnerable if fw < X) or "through/up to X" (vulnerable if fw <= X) in the text.
    static func versionVerdict(firmware: String, text: String) -> Verdict {
        guard let fw = numericVersion(firmware) else { return .unknown }
        let rx = try! NSRegularExpression(pattern: "(before|prior to|earlier than|through|up to|<=|<)\\s*(?:version\\s*)?v?(\\d+(?:\\.\\d+)+)",
                                          options: .caseInsensitive)
        let ns = text as NSString
        guard let m = rx.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) else { return .unknown }
        let op = ns.substring(with: m.range(at: 1)).lowercased()
        let boundStr = ns.substring(with: m.range(at: 2))
        guard let bound = numericVersion(boundStr) else { return .unknown }
        let cmp = compare(fw, bound)
        let inclusive = ["through", "up to", "<="].contains(op)
        return (cmp < 0 || (inclusive && cmp == 0)) ? .vulnerable(boundStr) : .patched(boundStr)
    }

    static func numericVersion(_ s: String) -> [Int]? {
        guard let r = s.range(of: "\\d+(\\.\\d+)+", options: .regularExpression) else { return nil }
        return s[r].split(separator: ".").compactMap { Int($0) }
    }

    static func compare(_ a: [Int], _ b: [Int]) -> Int {
        for i in 0..<max(a.count, b.count) {
            let x = i < a.count ? a[i] : 0, y = i < b.count ? b[i] : 0
            if x != y { return x < y ? -1 : 1 }
        }
        return 0
    }

    // 2. Client vendors against KEVs and critical CVEs
    static let corporateWords: Set<String> = ["inc", "inc.", "co", "co.", "ltd", "ltd.", "llc", "corp", "corporation", "company",
        "technology", "technologies", "tech", "electronics", "electronic", "digital", "communication", "communications",
        "international", "group", "limited", "gmbh", "ag", "sa", "srl", "spa", "the", "and", "&", "mobile", "devices",
        "hangzhou", "shenzhen", "guangdong", "beijing", "shanghai", "zhejiang", "dongguan", "xiamen", "wuhan", "chengdu",
        "unknown", "other", "intelligent", "network", "networks", "systems", "system", "products", "industrial"]

    /// "Hangzhou Hikvision Digital Technology Co.,Ltd." → "Hikvision"
    static func brand(_ vendor: String) -> String? {
        let tokens = vendor.replacingOccurrences(of: ",", with: " ")
            .split(whereSeparator: { $0 == " " || $0 == "(" || $0 == ")" }).map(String.init)
        return tokens.first { $0.count >= 3 && !corporateWords.contains($0.lowercased()) }
    }

    static func vendors(clients: [JSON], intel: RedPillFeed.Result) -> [Finding] {
        var byBrand: [String: Int] = [:]
        for c in clients {
            let v = (c["vendor"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (c["osName"] as? String ?? "")
            if let b = brand(v) { byBrand[b, default: 0] += 1 }
        }
        func mentions(_ text: String, _ brand: String) -> Bool {
            text.range(of: "(?<![A-Za-z0-9])\(NSRegularExpression.escapedPattern(for: brand))(?![A-Za-z0-9])",
                       options: [.regularExpression, .caseInsensitive]) != nil
        }
        var out: [Finding] = []
        for (b, n) in byBrand.sorted(by: { $0.value > $1.value }) {
            let kev = intel.kev.filter { mentions($0.vendor, b) || mentions($0.product, b) }
            let crit = intel.criticalCVEs.filter { mentions($0.text, b) }
            guard !kev.isEmpty || !crit.isEmpty else { continue }
            if !kev.isEmpty {
                let ransom = kev.contains { $0.ransomware }
                let list = kev.prefix(3).map { "\($0.id) (\($0.product))" }.joined(separator: ", ")
                out.append(Finding(check: .vendor, severity: ransom ? .high : .medium,
                                   title: "\(b): \(kev.count) actively exploited \(kev.count == 1 ? "vulnerability" : "vulnerabilities")",
                                   detail: "\(n) \(b) \(n == 1 ? "device" : "devices") on the network. KEV: \(list)\(ransom ? ". Also used by ransomware" : ""). Make sure the devices are up to date.",
                                   url: kev.first?.url))
            }
            if !crit.isEmpty {
                let list = crit.prefix(3).map { String(format: "%@ (%.1f)", $0.id, $0.score) }.joined(separator: ", ")
                out.append(Finding(check: .vendor, severity: .low,
                                   title: "\(b): \(crit.count) recent critical \(crit.count == 1 ? "CVE" : "CVEs")",
                                   detail: "\(n) \(b) \(n == 1 ? "device" : "devices") on the network. For example \(list). They may concern other products from the same vendor.",
                                   url: crit.first?.url))
            }
        }
        return out
    }

    // 3. New or suspicious devices
    static func isRandomMAC(_ mac: String) -> Bool {
        let hex = mac.replacingOccurrences(of: "[^0-9A-Fa-f]", with: "", options: .regularExpression)
        guard hex.count >= 2, let second = Int(String(hex[hex.index(after: hex.startIndex)]), radix: 16) else { return false }
        return second & 0x2 != 0   // "locally administered" bit
    }

    static func newDevices(clients: [JSON], history: ClientHistory, label: (JSON) -> String) -> [Finding] {
        var out: [Finding] = []
        let now = Date()
        let cal = Calendar.current
        if let baseline = history.baselineAt {
            for c in clients {
                guard let mac = (c["mac"] as? String)?.uppercased(), let e = history.clients[mac],
                      e.firstSeen > baseline.addingTimeInterval(60), now.timeIntervalSince(e.firstSeen) < 7 * 86400 else { continue }
                let hour = cal.component(.hour, from: e.firstSeen)
                let night = hour < 6
                let vendor = (c["vendor"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "unknown vendor"
                out.append(Finding(check: .devices, severity: night ? .high : .medium,
                                   title: "New device: \(label(c))",
                                   detail: "\(vendor), on \(c["ssid"] as? String ?? (c["wireless"] as? Bool == false ? "wired" : "the network")). First seen \(e.firstSeen.formatted(date: .abbreviated, time: .shortened))\(night ? ", at night" : "")."))
            }
        } else {
            out.append(Finding(check: .devices, severity: .info, title: "Baseline created",
                               detail: "From now on, devices that connect for the first time are reported."))
        }
        let random = clients.filter { isRandomMAC($0["mac"] as? String ?? "") }
        if !random.isEmpty {
            out.append(Finding(check: .devices, severity: .info, title: "\(random.count) \(random.count == 1 ? "device" : "devices") with a randomized MAC",
                               detail: "Usually phones and computers with Wi-Fi privacy on: \(random.prefix(8).map(label).joined(separator: ", ")). Normal, but they can't be recognized from one connection to the next."))
        }
        let unnamed = clients.filter { label($0) == ($0["mac"] as? String ?? "") && ($0["vendor"] as? String ?? "").isEmpty }
        if !unnamed.isEmpty {
            out.append(Finding(check: .devices, severity: .low, title: "\(unnamed.count) \(unnamed.count == 1 ? "device" : "devices") with no name or vendor",
                               detail: "To identify: \(unnamed.prefix(8).map(label).joined(separator: ", "))."))
        }
        let guests = clients.filter { $0["guest"] as? Bool == true }
        if !guests.isEmpty {
            out.append(Finding(check: .devices, severity: .info, title: "\(guests.count) \(guests.count == 1 ? "device" : "devices") on the guest network",
                               detail: guests.prefix(8).map(label).joined(separator: ", ")))
        }
        return out
    }

    // 4. Wi-Fi network configuration
    static func wifi(ssids: [JSON]) -> [Finding] {
        var out: [Finding] = []
        for w in ssids where (w["ssidEnable"] as? Bool) != false {
            let name = w["name"] as? String ?? "?"
            let sec = w["security"] as? Int ?? -1
            let psk = w["pskSetting"] as? JSON ?? [:]
            let ver = psk["versionPsk"] as? Int ?? -1
            let enc = psk["encryptionPsk"] as? Int ?? -1
            let codes = "codes: security=\(sec), versionPsk=\(ver), encryptionPsk=\(enc)"
            switch sec {
            case 0:
                let portal = w["portalEnable"] as? Bool == true
                out.append(Finding(check: .wifi, severity: portal ? .medium : .high, title: "\(name): open network",
                                   detail: portal ? "No encryption, access through a portal. Wi-Fi traffic can be read by anyone nearby."
                                                  : "No password and no encryption: anyone can join and read the traffic."))
            case 1:
                out.append(Finding(check: .wifi, severity: .high, title: "\(name): WEP", detail: "WEP encryption, breakable in minutes. Switch to WPA2/WPA3."))
            case 3:
                switch ver {
                case 1: out.append(Finding(check: .wifi, severity: .high, title: "\(name): WPA only", detail: "WPA (first version) is insecure. Use WPA2/WPA3. (\(codes))"))
                case 3: out.append(Finding(check: .wifi, severity: .medium, title: "\(name): mixed WPA/WPA2 mode", detail: "WPA compatibility weakens the network. Use WPA2 only or WPA2/WPA3. (\(codes))"))
                case 2: out.append(Finding(check: .wifi, severity: .low, title: "\(name): WPA2 only", detail: "Fine, but if your devices support it, WPA2/WPA3 is better (protects against password attacks). (\(codes))"))
                default: break
                }
                if enc == 2 {
                    out.append(Finding(check: .wifi, severity: .high, title: "\(name): TKIP encryption", detail: "TKIP is deprecated. Use AES (CCMP). (\(codes))"))
                }
                if let len = w["pskKeyLength"] as? Int, len < 12 {
                    out.append(Finding(check: .wifi, severity: .medium, title: "\(name): short Wi-Fi password",
                                       detail: "The password has \(len) characters. Under 12 it is more exposed to brute-force attacks."))
                }
            default: break
            }
            if (w["pmfMode"] as? Int) == 3 {
                out.append(Finding(check: .wifi, severity: .low, title: "\(name): PMF disabled",
                                   detail: "Protected Management Frames prevent forced-disconnection attacks. Set it to at least \"Capable\"."))
            }
            let looksGuest = name.range(of: "guest|ospit", options: [.regularExpression, .caseInsensitive]) != nil
            if looksGuest && (w["guestNetEnable"] as? Bool) != true && (w["guestNetEnable"] as? Int) != 1 {
                out.append(Finding(check: .wifi, severity: .medium, title: "\(name): guest network not isolated",
                                   detail: "The name suggests a guest network but the \"Guest Network\" option is off: guests can see your devices."))
            }
            if (w["broadcast"] as? Bool) == false || (w["broadcast"] as? Int) == 0 {
                out.append(Finding(check: .wifi, severity: .info, title: "\(name): hidden SSID",
                                   detail: "Hiding the name does not protect the network and makes devices look for it even away from home."))
            }
        }
        return out
    }
}
