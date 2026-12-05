// SPDX-License-Identifier: GPL-3.0-or-later

import Foundation
import Network
import Security

struct RelayTunnelConfig: Codable {
    var relayHost = "eblan.online"
    var relayPort: UInt16 = 8443
    var targetHost = "10.7.1.1"
    var targetPort: UInt16 = 62078
    var p12Password = "relay"
}

final class RelayTunnel {
    static let shared = RelayTunnel()

    private let queue = DispatchQueue(label: "tunnel")
    private var config = RelayTunnelConfig()
    private var identity: SecIdentity?
    private var anchors: [SecCertificate] = []
    private var control: NWConnection?
    private var buffer = Data()
    private var started = false

    private var token: BackgroundRun.Token?

    private var documents: URL {
        URL.documentsDirectory.appendingPathComponent("relay-tunnel")
    }

    func start() {
        try? FileManager.default.createDirectory(at: documents, withIntermediateDirectories: true)
        queue.async {
            if self.started {
                return
            }
            let configURL = self.documents.appendingPathComponent("config.json")
            guard FileManager.default.fileExists(atPath: configURL.path) else {
                return
            }
            self.started = true
            self.loadConfig()
            guard self.loadCredentials() else {
                return
            }
            Task { @MainActor in
                self.token = BackgroundRun.shared.beginTask("relay tunnel") { [weak self] in
                    self?.log("background run ended")
                }
            }
            self.connectControl()
        }
    }

    private func log(_ message: String) {
        Task { @MainActor in
            LogStore.shared.log("[relay] " + message)
        }
    }

    private func loadConfig() {
        let url = documents.appendingPathComponent("config.json")
        if let data = try? Data(contentsOf: url),
           let decoded = try? JSONDecoder().decode(RelayTunnelConfig.self, from: data) {
            config = decoded
        }
    }

    private func loadCredentials() -> Bool {
        let p12URL = documents.appendingPathComponent("phone.p12")
        let caURL = documents.appendingPathComponent("ca.crt")
        guard let p12 = try? Data(contentsOf: p12URL) else {
            log("missing Documents/phone.p12")
            return false
        }
        guard let pem = try? String(contentsOf: caURL, encoding: .utf8) else {
            log("missing Documents/ca.crt")
            return false
        }
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: config.p12Password] as CFDictionary
        let result = SecPKCS12Import(p12 as CFData, options, &items)
        guard result == errSecSuccess,
              let first = (items as? [[String: Any]])?.first,
              let found = first[kSecImportItemIdentity as String] else {
            log("phone.p12 import failed: \(result)")
            return false
        }
        identity = (found as! SecIdentity)
        let base64 = pem
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") && !$0.isEmpty }
            .joined()
        guard let der = Data(base64Encoded: base64),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            log("ca.crt parse failed")
            return false
        }
        anchors = [certificate]
        return true
    }

    private func makeRelayConnection() -> NWConnection {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_tls_server_name(options, config.relayHost)
        sec_protocol_options_set_local_identity(options, sec_identity_create(identity!)!)
        let anchors = self.anchors
        let host = config.relayHost
        sec_protocol_options_set_verify_block(options, { _, trustRef, complete in
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString))
            complete(SecTrustEvaluateWithError(trust, nil))
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        return NWConnection(
            host: NWEndpoint.Host(config.relayHost),
            port: NWEndpoint.Port(rawValue: config.relayPort)!,
            using: parameters
        )
    }

    private func connectControl() {
        let connection = makeRelayConnection()
        control = connection
        buffer = Data()
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else {
                return
            }
            switch state {
            case .ready:
                self.log("control connected")
                let hello = "{\"op\":\"control\"}\n".data(using: .utf8)!
                connection.send(content: hello, completion: .contentProcessed { _ in })
                self.readControl(connection)
            case .failed(let error):
                self.log("control failed: \(error)")
                self.reconnect(connection)
            case .cancelled:
                self.reconnect(connection)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func reconnect(_ connection: NWConnection) {
        guard control === connection else {
            return
        }
        control = nil
        connection.cancel()
        queue.asyncAfter(deadline: .now() + 3) {
            self.connectControl()
        }
    }

    private func readControl(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            guard let self else {
                return
            }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.drainControlBuffer()
            }
            if isComplete || error != nil {
                self.log("control closed")
                self.reconnect(connection)
                return
            }
            self.readControl(connection)
        }
    }

    private func drainControlBuffer() {
        while let newline = buffer.firstIndex(of: 0x0A) {
            let lineData = buffer[buffer.startIndex..<newline]
            buffer.removeSubrange(buffer.startIndex...newline)
            let line = String(decoding: lineData, as: UTF8.self)
            let parts = line.split(separator: " ")
            if parts.count == 2, parts[0] == "OPEN" {
                openStream(String(parts[1]))
            }
        }
    }

    private func openStream(_ id: String) {
        log("stream \(id.prefix(8)) requested")
        let relay = makeRelayConnection()
        let target = NWConnection(
            host: NWEndpoint.Host(config.targetHost),
            port: NWEndpoint.Port(rawValue: config.targetPort)!,
            using: .tcp
        )
        let bridge = RelayBridge(relay: relay, target: target, queue: queue) { [weak self] message in
            self?.log("stream \(id.prefix(8)) \(message)")
        }
        bridge.start(hello: "{\"op\":\"data\",\"id\":\"\(id)\"}\n")
    }
}

final class RelayBridge {
    private let relay: NWConnection
    private let target: NWConnection
    private let queue: DispatchQueue
    private let report: (String) -> Void
    private var relayReady = false
    private var targetReady = false
    private var pumping = false
    private var closed = false

    init(relay: NWConnection, target: NWConnection, queue: DispatchQueue, report: @escaping (String) -> Void) {
        self.relay = relay
        self.target = target
        self.queue = queue
        self.report = report
    }

    func start(hello: String) {
        relay.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                relay.send(content: hello.data(using: .utf8)!, completion: .contentProcessed { [self] error in
                    if error != nil {
                        close("hello failed")
                        return
                    }
                    relayReady = true
                    beginPump()
                })
            case .waiting(let error):
                report("relay waiting: \(error)")
            case .failed(let error):
                close("relay failed: \(error)")
            case .cancelled:
                close("relay cancelled")
            default:
                break
            }
        }
        target.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                targetReady = true
                beginPump()
            case .waiting(let error):
                report("target waiting: \(error)")
            case .preparing:
                report("target preparing")
            case .failed(let error):
                close("target failed: \(error)")
            case .cancelled:
                close("target cancelled")
            default:
                break
            }
        }
        relay.start(queue: queue)
        target.start(queue: queue)
    }

    private func beginPump() {
        guard relayReady, targetReady, !pumping else {
            return
        }
        pumping = true
        report("open")
        pump(from: relay, to: target)
        pump(from: target, to: relay)
    }

    private func pump(from source: NWConnection, to destination: NWConnection) {
        source.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] data, _, isComplete, error in
            if let data, !data.isEmpty {
                destination.send(content: data, completion: .contentProcessed { [self] sendError in
                    if sendError != nil {
                        close("send failed")
                    } else if !isComplete && error == nil {
                        pump(from: source, to: destination)
                    }
                })
            } else if !isComplete && error == nil {
                pump(from: source, to: destination)
            }
            if isComplete || error != nil {
                close("closed")
            }
        }
    }

    private func close(_ reason: String) {
        if closed {
            return
        }
        closed = true
        report(reason)
        relay.cancel()
        target.cancel()
    }
}
