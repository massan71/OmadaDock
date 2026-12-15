import SwiftUI

struct MenuView: View {
    @EnvironmentObject var model: AppModel
    @State private var question = ""
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("OmadaDock").font(.headline)
                Spacer()
                if model.isRefreshing { ProgressView().controlSize(.small) }
                Button { Task { await model.refresh() } } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless).help("Aggiorna dati dal controller")
            }

            if let s = model.snapshot {
                HStack(spacing: 16) {
                    Label("\(s.sites.count) siti", systemImage: "building.2")
                    Label("\(s.deviceCount) dispositivi", systemImage: "server.rack")
                    Label("\(s.clientCount) client", systemImage: "laptopcomputer.and.iphone")
                }.font(.caption)
                if s.offlineDevices.isEmpty {
                    Label("Tutti i dispositivi online", systemImage: "checkmark.circle").foregroundStyle(.green).font(.caption)
                } else {
                    VStack(alignment: .leading, spacing: 2) {
                        Label("Offline:", systemImage: "xmark.octagon").foregroundStyle(.red)
                        ForEach(s.offlineDevices, id: \.self) { Text("• \($0)") }
                    }.font(.caption)
                }
                Text("Aggiornato \(s.takenAt.formatted(date: .omitted, time: .shortened))")
                    .font(.caption2).foregroundStyle(.secondary)
            }

            if let err = model.error {
                Text(err).font(.caption).foregroundStyle(.red).textSelection(.enabled)
            }

            RedPillSection().environmentObject(model)
            SecuritySection().environmentObject(model)

            Divider()

            TextField("Domanda (opzionale), es. perché il Wi-Fi in cucina è lento?", text: $question)
                .textFieldStyle(.roundedBorder)
                .onSubmit { Task { await model.analyze(question: question) } }
            HStack {
                Button {
                    Task { await model.analyze(question: question) }
                } label: {
                    Label("Analizza con AI", systemImage: "sparkles")
                }
                .disabled(model.isAnalyzing)
                if model.isAnalyzing { ProgressView().controlSize(.small) }
                Spacer()
                if !model.analysis.isEmpty {
                    Button("Copia") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(model.analysis, forType: .string)
                    }.buttonStyle(.borderless)
                }
            }

            if !model.analysis.isEmpty {
                ScrollView {
                    Text(markdown(model.analysis))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }.frame(maxHeight: 340)
            }

            Divider()
            HStack {
                Button("Impostazioni…") {
                    // In un'app solo-barra-dei-menu SettingsLink spesso non apre nulla:
                    // apro una finestra dedicata e porto l'app in primo piano.
                    openWindow(id: "settings")
                    NSApp.activate(ignoringOtherApps: true)
                }
                Spacer()
                Button("Esci") { NSApp.terminate(nil) }
            }.buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 420)
    }

    private func markdown(_ s: String) -> AttributedString {
        (try? AttributedString(markdown: s, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)))
            ?? AttributedString(s)
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var omadaSecret = Keychain.get("omadaClientSecret")
    @State private var omadaPassword = Keychain.get("omadaPassword")
    @State private var ollamaKey = Keychain.get("ollamaApiKey")
    @State private var saved = false

    var body: some View {
        Form {
            Section("Controller Omada") {
                TextField("URL interfaccia", text: model.$omadaURL, prompt: Text("https://192.168.0.2:8043"))
                HStack {
                    TextField("Omada ID", text: model.$omadacId, prompt: Text("rilevato automaticamente"))
                    Button("Rileva") { Task { await model.detectOmadacId() } }
                }
                if !model.controllerVersion.isEmpty {
                    Text("Controller versione \(model.controllerVersion)").font(.caption).foregroundStyle(.secondary)
                }
                Picker("Accesso", selection: model.$authModeRaw) {
                    ForEach(OmadaAuthMode.allCases) { Text($0.rawValue).tag($0.rawValue) }
                }
                if model.authMode == .openAPI {
                    TextField("Client ID", text: model.$clientId)
                    SecureField("Client Secret", text: $omadaSecret)
                } else {
                    TextField("Utente", text: model.$omadaUser)
                    SecureField("Password", text: $omadaPassword)
                    Text("Consigliato: un account locale dedicato, con ruolo Viewer (sola lettura).")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Toggle("Accetta certificato self-signed del controller", isOn: model.$allowSelfSigned)
            }
            Section("Red Pill – threat intelligence") {
                TextField("URL", text: model.$redpillURL)
                TextField("Termini extra (separati da virgola)", text: model.$extraTerms,
                          prompt: Text("es. Fortinet, Synology, Ubiquiti"))
                Text("Cerco sempre TP-Link, Omada e i modelli dei tuoi dispositivi.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("AI – Ollama") {
                TextField("URL", text: model.$ollamaURL, prompt: Text("https://ollama.com oppure http://localhost:11434"))
                SecureField("API key (vuota per Ollama locale)", text: $ollamaKey)
                HStack {
                    TextField("Modello", text: model.$ollamaModel)
                    Button("Carica modelli") {
                        Keychain.set(ollamaKey, for: "ollamaApiKey")
                        Task { await model.loadModels() }
                    }
                }
                if !model.availableModels.isEmpty {
                    Picker("Disponibili", selection: model.$ollamaModel) {
                        ForEach(model.availableModels, id: \.self) { Text($0).tag($0) }
                    }
                }
                Toggle("Anonimizza nomi, MAC e IP prima dell'invio", isOn: model.$anonymize)
            }
            Section("Aggiornamento") {
                Stepper("Ogni \(model.refreshMinutes) min (0 = manuale)", value: model.$refreshMinutes, in: 0...120)
            }
            HStack {
                Spacer()
                if saved { Text("Salvato").foregroundStyle(.secondary) }
                Button("Salva e prova") {
                    Keychain.set(omadaSecret, for: "omadaClientSecret")
                    Keychain.set(omadaPassword, for: "omadaPassword")
                    Keychain.set(ollamaKey, for: "ollamaApiKey")
                    model.normalizeSettings()
                    model.scheduleTimer()
                    saved = true
                    Task { await model.refresh() }
                }.keyboardShortcut(.defaultAction)
            }
        }
        .formStyle(.grouped)
        .frame(width: 520)
        .padding()
    }
}

struct RedPillSection: View {
    @EnvironmentObject var model: AppModel
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Label("Red Pill", systemImage: "pills").font(.subheadline.bold())
                Spacer()
                if let d = model.threatsUpdated {
                    Text(d.formatted(date: .omitted, time: .shortened)).font(.caption2).foregroundStyle(.secondary)
                }
            }
            if let e = model.threatError {
                Text(e).font(.caption).foregroundStyle(.orange)
            } else if model.threats.matches.isEmpty {
                Label("Nessuna vulnerabilità nota per TP-Link/Omada o i tuoi modelli", systemImage: "checkmark.shield")
                    .font(.caption).foregroundStyle(.green)
            } else {
                DisclosureGroup(isExpanded: $expanded) {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(model.threats.matches) { t in
                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 4) {
                                        Text(t.kind).font(.caption2.bold()).foregroundStyle(.red)
                                        if let u = t.url { Link(t.id, destination: u).font(.caption) }
                                        else { Text(t.id).font(.caption) }
                                        Text("· \(t.severity)").font(.caption2).foregroundStyle(.secondary)
                                    }
                                    Text(t.title == t.id ? t.detail : t.title).font(.caption2).lineLimit(2)
                                    Text("corrisponde a: \(t.matchedTerm)").font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }.frame(maxHeight: 160)
                } label: {
                    Label("\(model.threats.matches.count) minacce rilevanti", systemImage: "exclamationmark.shield")
                        .font(.caption).foregroundStyle(.red)
                }
            }
        }
    }
}

struct SecuritySection: View {
    @EnvironmentObject var model: AppModel
    @State private var expanded = false
    @State private var showInfo = false

    private func color(_ s: Finding.Severity) -> Color {
        switch s { case .high: .red; case .medium: .orange; case .low: .yellow; case .info: .secondary }
    }

    var body: some View {
        let visible = model.findings.filter { showInfo || $0.severity > .info }
        let worst = model.findings.map(\.severity).max() ?? .info
        VStack(alignment: .leading, spacing: 4) {
            Label("Controlli di sicurezza", systemImage: "checkmark.shield").font(.subheadline.bold())
            if model.findings.isEmpty {
                Text("In attesa dei dati dal controller").font(.caption).foregroundStyle(.secondary)
            } else {
                DisclosureGroup(isExpanded: $expanded) {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(visible) { f in
                                HStack(alignment: .top, spacing: 6) {
                                    Circle().fill(color(f.severity)).frame(width: 7, height: 7).padding(.top, 4)
                                    VStack(alignment: .leading, spacing: 1) {
                                        HStack(spacing: 4) {
                                            Text(f.check.rawValue).font(.caption2.bold()).foregroundStyle(.secondary)
                                            if let u = f.url { Link(f.title, destination: u).font(.caption) }
                                            else { Text(f.title).font(.caption) }
                                        }
                                        Text(f.detail).font(.caption2).fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                        }
                    }.frame(maxHeight: 220)
                    Toggle("Mostra anche le informazioni", isOn: $showInfo).font(.caption2).toggleStyle(.checkbox)
                } label: {
                    let n = model.findings.filter { $0.severity > .info }.count
                    Label(n == 0 ? "Nessun problema trovato" : "\(n) da guardare",
                          systemImage: n == 0 ? "checkmark.circle" : "exclamationmark.triangle")
                        .font(.caption).foregroundStyle(n == 0 ? .green : color(worst))
                }
            }
        }
    }
}
