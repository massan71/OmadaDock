import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    // Controller Omada
    @AppStorage("omadaURL") var omadaURL = "https://192.168.0.2:8043"
    @AppStorage("omadacId") var omadacId = ""
    @AppStorage("clientId") var clientId = ""
    @AppStorage("authMode") var authModeRaw = OmadaAuthMode.openAPI.rawValue
    @AppStorage("omadaUser") var omadaUser = ""
    var authMode: OmadaAuthMode { OmadaAuthMode(rawValue: authModeRaw) ?? .openAPI }
    @AppStorage("allowSelfSigned") var allowSelfSigned = true
    // Red Pill (threat intel)
    @AppStorage("redpillURL") var redpillURL = "https://massan71.github.io/breach-monitor/"
    @AppStorage("extraTerms") var extraTerms = ""
    // Ollama
    @AppStorage("ollamaURL") var ollamaURL = "https://ollama.com"
    @AppStorage("ollamaModel") var ollamaModel = "gpt-oss:120b"
    // Generali
    @AppStorage("anonymize") var anonymize = true
    @AppStorage("refreshMinutes") var refreshMinutes = 5

    @Published var snapshot: NetworkSnapshot?
    @Published var threats = RedPillFeed.Result()
    @Published var threatsUpdated: Date?
    @Published var analysis = ""
    @Published var error: String?
    @Published var threatError: String?
    @Published var isRefreshing = false
    @Published var isAnalyzing = false
    @Published var availableModels: [String] = []
    @Published var controllerVersion = ""
    @Published var findings: [Finding] = []
    private var history = ClientHistory.load()

    private var timer: Timer?

    var statusSymbol: String {
        if error != nil { return "exclamationmark.triangle" }
        if !threats.matches.isEmpty || findings.contains(where: { $0.severity == .high }) {
            return "shield.lefthalf.filled.trianglebadge.exclamationmark"
        }
        guard let s = snapshot else { return "network" }
        return s.offlineDevices.isEmpty ? "wifi" : "wifi.exclamationmark"
    }

    init() {
        Self.migrateSettingsFromOmadaPill()
        scheduleTimer()
        Task { await refresh() }
    }

    /// Copia una volta le impostazioni salvate quando l'app si chiamava OmadaPill.
    static func migrateSettingsFromOmadaPill() {
        let d = UserDefaults.standard
        guard !d.bool(forKey: "migratedFromOmadaPill"), let old = UserDefaults(suiteName: "local.omadapill") else { return }
        for k in ["omadaURL", "omadacId", "clientId", "authMode", "omadaUser", "allowSelfSigned", "redpillURL",
                  "extraTerms", "ollamaURL", "ollamaModel", "anonymize", "refreshMinutes"] {
            if d.object(forKey: k) == nil, let v = old.object(forKey: k) { d.set(v, forKey: k) }
        }
        d.set(true, forKey: "migratedFromOmadaPill")
    }

    func scheduleTimer() {
        timer?.invalidate()
        guard refreshMinutes > 0 else { return }
        timer = Timer.scheduledTimer(withTimeInterval: Double(refreshMinutes) * 60, repeats: true) { [weak self] _ in
            Task { await self?.refresh() }
        }
    }

    /// Solo schema://host:porta: toglie spazi, a-capo ed eventuali percorsi incollati (es. /openapi/login).
    var controllerBaseURL: URL? {
        var text = omadaURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.contains("://") { text = "https://" + text }
        guard let c = URLComponents(string: text), let host = c.host, !host.isEmpty else { return nil }
        var base = URLComponents()
        base.scheme = c.scheme ?? "https"
        base.host = host
        base.port = c.port
        return base.url
    }

    /// Riscrive il campo URL in forma pulita (chiamato al salvataggio).
    func normalizeSettings() {
        if let u = controllerBaseURL { omadaURL = u.absoluteString }
        clientId = clientId.trimmingCharacters(in: .whitespacesAndNewlines)
        omadacId = omadacId.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func makeOmada() throws -> OmadaClient {
        guard let url = controllerBaseURL else { throw OmadaError(message: "URL controller non valido: usa https://indirizzo:porta") }
        switch authMode {
        case .openAPI:
            let secret = Keychain.get("omadaClientSecret")
            guard !omadacId.isEmpty, !clientId.isEmpty, !secret.isEmpty else {
                throw OmadaError(message: "Configura URL, Client ID e Client Secret nelle Impostazioni")
            }
            return OmadaClient(baseURL: url, omadacId: omadacId, mode: .openAPI,
                               user: clientId.trimmingCharacters(in: .whitespacesAndNewlines),
                               secret: secret, allowSelfSigned: allowSelfSigned)
        case .localAccount:
            let password = Keychain.get("omadaPassword")
            guard !omadacId.isEmpty, !omadaUser.isEmpty, !password.isEmpty else {
                throw OmadaError(message: "Configura URL, utente e password del controller nelle Impostazioni")
            }
            return OmadaClient(baseURL: url, omadacId: omadacId, mode: .localAccount,
                               user: omadaUser.trimmingCharacters(in: .whitespacesAndNewlines),
                               secret: password, allowSelfSigned: allowSelfSigned)
        }
    }

    private func makeOllama() throws -> OllamaClient {
        guard let url = URL(string: ollamaURL), url.host != nil else { throw OmadaError(message: "URL Ollama non valido") }
        return OllamaClient(baseURL: url, apiKey: Keychain.get("ollamaApiKey"), model: ollamaModel)
    }

    /// Aggiorna Omada e Red Pill in parallelo; un errore di uno non blocca l'altro.
    /// Legge l'Omada ID dal controller (GET /api/info).
    @discardableResult
    func detectOmadacId() async -> Bool {
        normalizeSettings()
        do {
            guard let url = controllerBaseURL else { throw OmadaError(message: "URL controller non valido: usa https://indirizzo:porta") }
            let info = try await OmadaClient.controllerInfo(baseURL: url, allowSelfSigned: allowSelfSigned)
            guard let id = info["omadacId"] as? String, !id.isEmpty else {
                throw OmadaError(message: "Il controller non ha restituito l'Omada ID")
            }
            omadacId = id
            controllerVersion = (info["controllerVer"] as? String) ?? ""
            Log.write("Omada ID rilevato, controller \(controllerVersion)")
            return true
        } catch {
            Log.write("Rilevamento Omada ID fallito: \(error)")
            self.error = "Omada ID: \(error.localizedDescription)"
            return false
        }
    }

    func refresh() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        if omadacId.isEmpty { await detectOmadacId() }
        do {
            let omada = try makeOmada()
            var snap = NetworkSnapshot()
            for site in try await omada.sites() {
                guard let id = site["siteId"] as? String ?? site["id"] as? String else { continue }
                async let devs = omada.devices(site: id)
                async let cls = omada.clients(site: id)
                var data = NetworkSnapshot.SiteData(name: site["name"] as? String ?? id, devices: try await devs, clients: try await cls)
                do { data.ssids = try await omada.ssids(site: id) }
                catch { Log.write("Lettura reti Wi-Fi fallita: \(error)") }
                snap.sites.append(data)
            }
            snapshot = snap
            error = nil
            logFieldNamesOnce(snap)
            history.update(with: snap.sites.flatMap(\.clients))
            history.save()
            Log.write("Aggiornamento OK (\(authMode.rawValue)): \(snap.sites.count) siti, \(snap.deviceCount) dispositivi, \(snap.clientCount) client")
        } catch {
            Log.write("Aggiornamento Omada fallito: \(error)")
            self.error = error.localizedDescription
        }
        await refreshThreats()
        runChecks()
    }

    func runChecks() {
        guard let snap = snapshot else { findings = []; return }
        findings = SecurityChecks.run(snapshot: snap, intel: threats, history: history)
        let counts = Dictionary(grouping: findings, by: \.severity).map { "\($0.key.label)=\($0.value.count)" }.sorted()
        Log.write("Controlli di sicurezza: \(findings.count) risultati (\(counts.joined(separator: ", ")))")
        for f in findings { Log.write("  [\(f.severity.label)] \(f.check.rawValue): \(f.title)") }
    }

    private var loggedFields = false
    /// Solo i NOMI dei campi (mai i valori), una volta per avvio: serve a capire cosa espone il controller.
    private func logFieldNamesOnce(_ snap: NetworkSnapshot) {
        guard !loggedFields, let site = snap.sites.first else { return }
        loggedFields = true
        if let d = site.devices.first { Log.write("Campi dispositivo: \(d.keys.sorted().joined(separator: ","))") }
        if let c = site.clients.first { Log.write("Campi client: \(c.keys.sorted().joined(separator: ","))") }
        for w in site.ssids {
            let psk = w["pskSetting"] as? JSON ?? [:]
            Log.write("SSID \(w["name"] ?? "?"): security=\(w["security"] ?? "-") versionPsk=\(psk["versionPsk"] ?? "-") encryptionPsk=\(psk["encryptionPsk"] ?? "-") pmfMode=\(w["pmfMode"] ?? "-") guestNetEnable=\(w["guestNetEnable"] ?? "-") broadcast=\(w["broadcast"] ?? "-") enabled=\(w["ssidEnable"] ?? "-") keyLen=\(w["pskKeyLength"] ?? "-")")
        }
    }

    func refreshThreats() async {
        do {
            guard let url = URL(string: redpillURL) else { throw OmadaError(message: "URL Red Pill non valido") }
            let terms = RedPillFeed.terms(for: snapshot, extra: extraTerms)
            threats = try await RedPillFeed(baseURL: url).fetch(terms: terms)
            threatsUpdated = Date()
            threatError = nil
        } catch {
            Log.write("Red Pill fallito: \(error)")
            threatError = error.localizedDescription
        }
    }

    func analyze(question: String) async {
        isAnalyzing = true
        defer { isAnalyzing = false }
        do {
            if snapshot == nil { await refresh() }
            guard let snap = snapshot else { throw OmadaError(message: error ?? "Nessun dato dal controller") }
            guard !ollamaModel.isEmpty else { throw OmadaError(message: "Scegli un modello Ollama nelle Impostazioni") }
            analysis = try await makeOllama().analyze(payload: payload(snap), question: question)
            error = nil
        } catch {
            Log.write("Analisi Ollama fallita: \(error)")
            self.error = error.localizedDescription
        }
    }

    /// JSON inviato all'AI: rete (eventualmente anonimizzata) + minacce Red Pill pertinenti.
    private func payload(_ snap: NetworkSnapshot) -> String {
        func t(_ x: Threat) -> JSON {
            ["kind": x.kind, "id": x.id, "title": x.title, "severity": x.severity,
             "matchedTerm": x.matchedTerm, "detail": String(x.detail.prefix(600))]
        }
        let network = (try? JSONSerialization.jsonObject(with: Data(snap.compactJSON(anonymize: anonymize).utf8))) ?? [:]
        let obj: JSON = [
            "network": network,
            "threats": threats.matches.prefix(40).map(t),
            "recentKEV": threats.recentKEV.map(t),
            "securityFindings": SecurityChecks.run(
                snapshot: snap, intel: threats, history: history,
                label: { [anonymize] x in anonymize ? NetworkSnapshot.pseudonym(SecurityChecks.displayName(x)) : SecurityChecks.displayName(x) }
            ).filter { $0.severity > .info }.map(\.asJSON),
        ]
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    func loadModels() async {
        do {
            availableModels = try await makeOllama().models()
            if availableModels.isEmpty { error = "Nessun modello restituito da Ollama" }
        } catch {
            self.error = "Modelli: \(error.localizedDescription)"
        }
    }
}
