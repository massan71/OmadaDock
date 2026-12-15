import Foundation

/// Una minaccia del feed Red Pill (KEV, CVE, advisory, patch-first) rilevante per la rete.
/// Voce di intelligence ridotta, per gli incroci con i produttori dei client.
struct IntelItem {
    let id: String
    let vendor: String
    let product: String
    let title: String
    let text: String
    let score: Double
    let ransomware: Bool
    let url: URL?
}

struct Threat: Identifiable, Hashable {
    let id: String          // CVE o titolo
    let kind: String        // KEV, CVE, Advisory, Patch-first
    let title: String
    let detail: String
    let url: URL?
    let severity: String    // es. "CRITICAL 9.8", "KEV ransomware"
    let matchedTerm: String
}

/// Legge l'API JSON pubblica di Red Pill (breach-monitor) e la incrocia con la rete Omada.
struct RedPillFeed {
    let baseURL: URL   // es. https://massan71.github.io/breach-monitor/

    struct Result {
        var matches: [Threat] = []
        var recentKEV: [Threat] = []   // contesto generale per l'AI
        var kev: [IntelItem] = []      // tutti i KEV (vulnerabilità sfruttate attivamente)
        var criticalCVEs: [IntelItem] = []  // CVE con punteggio >= 9
        var generated: String = ""
    }

    /// Termini da cercare: vendor + modelli dei dispositivi (EAP650, ER605, SG3428X…) + termini extra dell'utente.
    static func terms(for snapshot: NetworkSnapshot?, extra: String) -> [String] {
        var t: Set<String> = ["TP-Link", "TPLink", "Omada"]
        let rx = try! NSRegularExpression(pattern: "\\b[A-Z]{2,4}\\d{2,5}[A-Z]{0,3}\\b")
        for site in snapshot?.sites ?? [] {
            for d in site.devices {
                guard let m = d["model"] as? String else { continue }
                for r in rx.matches(in: m, range: NSRange(m.startIndex..., in: m)) {
                    if let range = Range(r.range, in: m) { t.insert(String(m[range])) }
                }
            }
        }
        for e in extra.split(separator: ",") {
            let s = e.trimmingCharacters(in: .whitespaces)
            if !s.isEmpty { t.insert(s) }
        }
        return t.sorted()
    }

    func fetch(terms: [String]) async throws -> Result {
        async let kev = list("api/kev.json")
        async let cves = list("api/cves.json")
        async let adv = list("api/advisories.json")
        async let pf = list("api/patch-first.json")

        let regexes: [(String, NSRegularExpression)] = terms.compactMap { term in
            let p = "(?<![A-Za-z0-9])" + NSRegularExpression.escapedPattern(for: term) + "(?![A-Za-z0-9])"
            return (try? NSRegularExpression(pattern: p, options: .caseInsensitive)).map { (term, $0) }
        }
        func match(_ text: String) -> String? {
            regexes.first { $0.1.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil }?.0
        }

        var out = Result()
        var seen = Set<String>()
        func add(_ t: Threat) { if seen.insert(t.kind + t.id).inserted { out.matches.append(t) } }

        let kevRows = try await kev
        for r in kevRows {
            let text = [r["vendor"], r["product"], r["title"], r["description"]].compactMap { $0 as? String }.joined(separator: " ")
            let threat = Threat(id: s(r["id"]), kind: "KEV", title: s(r["title"]), detail: s(r["description"]),
                                url: u(r["url"]), severity: (r["ransomware"] as? Bool == true) ? "KEV · usata da ransomware" : "KEV",
                                matchedTerm: match(text) ?? "")
            if !threat.matchedTerm.isEmpty { add(threat) }
        }
        out.kev = kevRows.map {
            IntelItem(id: s($0["id"]), vendor: s($0["vendor"]), product: s($0["product"]), title: s($0["title"]),
                      text: s($0["description"]), score: 10, ransomware: $0["ransomware"] as? Bool == true, url: u($0["url"]))
        }
        out.recentKEV = kevRows.prefix(10).map {
            Threat(id: s($0["id"]), kind: "KEV", title: s($0["title"]), detail: "", url: u($0["url"]),
                   severity: ($0["ransomware"] as? Bool == true) ? "ransomware" : "", matchedTerm: "")
        }
        let cveRows = try await cves
        out.criticalCVEs = cveRows.compactMap { r in
            guard let sc = r["score"] as? Double, sc >= 9 else { return nil }
            return IntelItem(id: s(r["id"]), vendor: "", product: "", title: s(r["id"]), text: s(r["description"]),
                             score: sc, ransomware: false, url: u(r["url"]))
        }
        for r in cveRows {
            let d = s(r["description"])
            if let m = match(d) {
                let score = (r["score"] as? Double).map { String(format: "%.1f", $0) } ?? ""
                add(Threat(id: s(r["id"]), kind: "CVE", title: s(r["id"]), detail: d, url: u(r["url"]),
                           severity: "\(s(r["severity"])) \(score)".trimmingCharacters(in: .whitespaces), matchedTerm: m))
            }
        }
        for r in try await pf {
            let text = [r["vendor"], r["product"], r["title"]].compactMap { $0 as? String }.joined(separator: " ")
            if let m = match(text) {
                add(Threat(id: s(r["cve"]), kind: "Patch-first", title: s(r["title"]), detail: "", url: nil,
                           severity: (r["kev_ransomware"] as? Bool == true) ? "priorità: ransomware" : "priorità", matchedTerm: m))
            }
        }
        for r in try await adv {
            let title = s(r["title"])
            if let m = match(title) {
                add(Threat(id: title, kind: "Advisory", title: title, detail: s(r["source"]), url: u(r["url"]),
                           severity: s(r["source"]), matchedTerm: m))
            }
        }
        return out
    }

    private func list(_ path: String) async throws -> [JSON] {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.timeoutInterval = 30
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw OmadaError(message: "Red Pill: \(path) non disponibile")
        }
        let obj = try JSONSerialization.jsonObject(with: data)
        if let d = obj as? JSON { return d["data"] as? [JSON] ?? [] }
        return obj as? [JSON] ?? []
    }

    private func s(_ v: Any?) -> String { v as? String ?? "" }
    private func u(_ v: Any?) -> URL? { (v as? String).flatMap(URL.init(string:)) }
}
