import Foundation

struct OmadaError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Accetta certificati self-signed SOLO per l'host del controller, e solo se l'utente l'ha abilitato.
final class TrustDelegate: NSObject, URLSessionDelegate {
    let trustedHost: String?
    init(trustedHost: String?) { self.trustedHost = trustedHost }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let host = trustedHost, challenge.protectionSpace.host == host,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

typealias JSON = [String: Any]

enum OmadaAuthMode: String, CaseIterable, Identifiable {
    case openAPI = "Open API (Client ID/Secret)"
    case localAccount = "Account locale (utente/password)"
    var id: String { rawValue }
}

/// Client per il controller Omada. Due modalità:
/// - Open API (Client Credentials): /openapi/v1/{omadacId}/...
/// - Account locale: le stesse API interne usate dall'interfaccia web, /{omadacId}/api/v2/...
actor OmadaClient {
    let baseURL: URL
    let omadacId: String
    let mode: OmadaAuthMode
    private let user: String      // Client ID oppure username
    private let secret: String    // Client Secret oppure password
    private let session: URLSession
    private var token: String?
    private var tokenExpiry = Date.distantPast

    init(baseURL: URL, omadacId: String, mode: OmadaAuthMode, user: String, secret: String, allowSelfSigned: Bool) {
        self.baseURL = baseURL
        self.omadacId = omadacId
        self.mode = mode
        self.user = user
        self.secret = secret
        let delegate = TrustDelegate(trustedHost: allowSelfSigned ? baseURL.host : nil)
        let cfg = URLSessionConfiguration.ephemeral   // cookie di sessione solo in memoria
        cfg.timeoutIntervalForRequest = 20
        self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    /// Info pubbliche del controller (nessun login richiesto): contiene omadacId e versione.
    static func controllerInfo(baseURL: URL, allowSelfSigned: Bool) async throws -> JSON {
        let delegate = TrustDelegate(trustedHost: allowSelfSigned ? baseURL.host : nil)
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: baseURL.appendingPathComponent("api/info"))
        req.timeoutInterval = 15
        let (data, _) = try await session.data(for: req)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? JSON,
              let result = obj["result"] as? JSON else {
            throw OmadaError(message: "Il controller non ha risposto su /api/info: controlla l'URL e la porta")
        }
        return result
    }

    // MARK: Auth

    private func accessToken() async throws -> String {
        if let token, Date() < tokenExpiry { return token }
        let path = mode == .openAPI ? "openapi/authorize/token" : "\(omadacId)/api/v2/login"
        var comps = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if mode == .openAPI { comps.queryItems = [URLQueryItem(name: "grant_type", value: "client_credentials")] }
        var req = URLRequest(url: comps.url!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let bodyObj: JSON = mode == .openAPI
            ? ["omadacId": omadacId, "client_id": user, "client_secret": secret]
            : ["username": user, "password": secret]
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)
        let result = try await send(req)
        guard let r = result as? JSON, let t = (r["accessToken"] ?? r["token"]) as? String else {
            throw OmadaError(message: "Risposta di login inattesa")
        }
        token = t
        // Open API: scade dopo expiresIn; account locale: rinnovo prudente ogni 20 minuti.
        let expiresIn = (r["expiresIn"] as? Double) ?? (mode == .openAPI ? 7200 : 1320)
        tokenExpiry = Date().addingTimeInterval(expiresIn - 120)
        return t
    }

    /// Esegue la richiesta e restituisce il campo `result`, controllando `errorCode`.
    private func send(_ req: URLRequest) async throws -> Any? {
        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? JSON else {
            throw OmadaError(message: "HTTP \(status): risposta non JSON da \(req.url?.path ?? "")")
        }
        let code = (obj["errorCode"] as? Int) ?? 0
        if code != 0 {
            let msg = obj["msg"] as? String ?? "errore sconosciuto"
            throw OmadaError(message: "Omada \(code): \(msg) [\(req.url?.path ?? "")]")
        }
        return obj["result"]
    }

    private func get(_ path: String, query: [String: String] = [:]) async throws -> Any? {
        let t = try await accessToken()
        var comps = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { comps.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
        var req = URLRequest(url: comps.url!)
        if mode == .openAPI {
            req.setValue("AccessToken=\(t)", forHTTPHeaderField: "Authorization")
        } else {
            req.setValue(t, forHTTPHeaderField: "Csrf-Token")   // più il cookie di sessione, gestito da URLSession
        }
        return try await send(req)
    }

    /// Scarica tutte le pagine di un endpoint paginato ({data, totalRows}).
    private func getAll(_ path: String, extra: [String: String] = [:], pageSize: Int = 200, maxPages: Int = 20) async throws -> [JSON] {
        var out: [JSON] = []
        for page in 1...maxPages {
            var q = extra
            if mode == .openAPI { q["page"] = "\(page)"; q["pageSize"] = "\(pageSize)" }
            else { q["currentPage"] = "\(page)"; q["currentPageSize"] = "\(pageSize)" }
            let r = try await get(path, query: q)
            if let list = r as? [JSON] { return list }   // alcuni endpoint v2 non sono paginati
            let rows = (r as? JSON)?["data"] as? [JSON] ?? []
            out += rows
            let total = (r as? JSON)?["totalRows"] as? Int ?? out.count
            if rows.isEmpty || out.count >= total { break }
        }
        return out
    }

    // MARK: Endpoint

    private var prefix: String { mode == .openAPI ? "openapi/v1/\(omadacId)" : "\(omadacId)/api/v2" }

    func sites() async throws -> [JSON] { try await getAll("\(prefix)/sites") }
    func devices(site: String) async throws -> [JSON] { try await getAll("\(prefix)/sites/\(site)/devices") }
    /// Reti Wi-Fi: prima i gruppi WLAN, poi gli SSID di ciascun gruppo.
    func ssids(site: String) async throws -> [JSON] {
        let base = mode == .openAPI ? "\(prefix)/sites/\(site)/wireless-network/wlans" : "\(prefix)/sites/\(site)/setting/wlans"
        var out: [JSON] = []
        for g in try await getAll(base) {
            guard let gid = (g["id"] ?? g["wlanId"]) as? String else { continue }
            for var ssid in try await getAll("\(base)/\(gid)/ssids") {
                ssid["wlanGroup"] = g["name"] ?? gid
                // La password Wi-Fi non deve restare in memoria né finire in log/AI: tengo solo la lunghezza.
                if var psk = ssid["pskSetting"] as? JSON {
                    if let key = psk.removeValue(forKey: "securityKey") as? String { ssid["pskKeyLength"] = key.count }
                    ssid["pskSetting"] = psk
                }
                for k in ["radiusSetting", "ppskSetting", "entSetting"] { ssid.removeValue(forKey: k) }
                out.append(ssid)
            }
        }
        return out
    }

    func clients(site: String) async throws -> [JSON] {
        try await getAll("\(prefix)/sites/\(site)/clients", extra: mode == .localAccount ? ["filters.active": "true"] : [:])
    }
}
