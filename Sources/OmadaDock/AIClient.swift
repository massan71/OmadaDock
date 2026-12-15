import Foundation

/// AI analysis with Ollama (native API): Ollama Cloud https://ollama.com with an API key,
/// or a local Ollama http://localhost:11434 (leave the key empty).
struct OllamaClient {
    let baseURL: URL
    let apiKey: String
    let model: String

    static let systemPrompt = """
    You are a network security engineer and a TP-Link Omada expert. You receive JSON with:
    - "network": managed devices and connected clients, from the Omada controller;
    - "securityFindings": results of the automatic checks (firmware, client vendors against known \
    vulnerabilities, new or unidentified devices, Wi-Fi configuration), each with a severity;
    - "threats": vulnerabilities and advisories from the Red Pill threat intelligence feed that mention \
    TP-Link/Omada or the models on the network; "recentKEV" is general context on exploited vulnerabilities.
    Answer in English, concisely, in simple Markdown:
    1. **Overall status** in one line (OK / Attention / Critical).
    2. **Exposure to known threats**: for each item in "threats", say whether it really affects a model \
    or firmware on the network, comparing model and firmwareVersion; if you can't tell, say so.
    3. **Security checks**: comment on the most serious "securityFindings", discard obvious false positives \
    (for example a CVE for a product that is clearly not on the network) and explain why.
    4. **Network issues** by severity: offline devices, firmware to update, high CPU/RAM, \
    clients with a weak signal (RSSI < -70 dBm) or low SNR, overloaded APs, unusual traffic.
    5. **Recommended actions**, concrete and numbered, by priority.
    Do not invent CVEs, versions or data that are not in the JSON.
    """

    private func request(_ path: String) -> URLRequest {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !apiKey.isEmpty { req.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization") }
        return req
    }

    func analyze(payload: String, question: String?) async throws -> String {
        var user = "```json\n\(payload)\n```"
        if let q = question, !q.isEmpty { user += "\n\nSpecific question: \(q)" }
        var req = request("api/chat")
        req.httpMethod = "POST"
        req.timeoutInterval = 300
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "model": model,
            "stream": false,
            "messages": [["role": "system", "content": Self.systemPrompt], ["role": "user", "content": user]],
        ] as JSON)
        let obj = try await send(req)
        guard let text = (obj["message"] as? JSON)?["content"] as? String, !text.isEmpty else {
            throw OmadaError(message: "Empty or unexpected Ollama response")
        }
        return text
    }

    /// Available models (GET /api/tags).
    func models() async throws -> [String] {
        let obj = try await send(request("api/tags"))
        return ((obj["models"] as? [JSON]) ?? []).compactMap { ($0["name"] ?? $0["model"]) as? String }.sorted()
    }

    private func send(_ req: URLRequest) async throws -> JSON {
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? JSON ?? [:]
        guard (200..<300).contains(status) else {
            let msg = (obj["error"] as? String) ?? String(decoding: data.prefix(300), as: UTF8.self)
            throw OmadaError(message: "Ollama HTTP \(status): \(msg)")
        }
        return obj
    }
}
