import XCTest
@testable import IPAWatch

private final class AuthMockProtocol: URLProtocol {
    static var handler: ((URLRequest) -> (Int, [String: String], Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler, let url = request.url, let client = self.client else { return }
        let (status, headers, data) = handler(request)
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!
        client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client.urlProtocol(self, didLoad: data)
        client.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

@MainActor
final class AuthTests: XCTestCase {
    private func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [AuthMockProtocol.self]
        return URLSession(configuration: configuration)
    }

    private func releaseJSON(_ tag: String) -> Data {
        Data(#"[{"tag_name":"\#(tag)","html_url":"https://github.com/a/b/releases/tag/\#(tag)","draft":false,"prerelease":false,"assets":[]}]"#.utf8)
    }

    func testRejectedTokenIsClearedAndPublicReleaseCheckContinues() async throws {
        var calls: [String?] = []
        var failures: [WatchError] = []
        AuthMockProtocol.handler = { request in
            let auth = request.value(forHTTPHeaderField: "Authorization")
            calls.append(auth)
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-GitHub-Api-Version"), "2022-11-28")
            if auth == "Bearer stale" { return (401, [:], Data(#"{"message":"Bad credentials"}"#.utf8)) }
            return (200, [:], self.releaseJSON("v2"))
        }
        defer { AuthMockProtocol.handler = nil }
        let client = ReleaseClient(session: session())
        client.onAuthFailure = { failures.append($0) }
        client.setToken("stale", anonymousReset: nil)

        let result = await client.check("a/b", cached: nil, feed: nil, channel: .stable)
        XCTAssertEqual(result.release?.tag, "v2")
        XCTAssertNil(result.warning)
        XCTAssertEqual(failures, [.unauthorized])
        XCTAssertEqual(calls, ["Bearer stale", nil])
    }

    func testSAMLForbiddenFallsBackToAnonymousReleaseCheck() async throws {
        var failures: [WatchError] = []
        AuthMockProtocol.handler = { request in
            if request.value(forHTTPHeaderField: "Authorization") == "Bearer unsso" {
                return (403, ["X-GitHub-SSO": "required; url=https://github.com/orgs/x/sso"],
                        Data(#"{"message":"Resource protected by organization SAML enforcement"}"#.utf8))
            }
            return (200, [:], self.releaseJSON("v3"))
        }
        defer { AuthMockProtocol.handler = nil }
        let client = ReleaseClient(session: session())
        client.onAuthFailure = { failures.append($0) }
        client.setToken("unssso", anonymousReset: nil)

        let result = await client.check("a/b", cached: nil, feed: nil, channel: .stable)
        XCTAssertEqual(result.release?.tag, "v3")
        XCTAssertEqual(failures, [.unauthorized])
    }

    func testVerifyTokenRejectsBadCredentialsWithoutClearingActiveToken() async throws {
        let quota = Data(#"{"resources":{"core":{"limit":5000,"remaining":4999,"reset":1800000000}}}"#.utf8)
        AuthMockProtocol.handler = { request in
            if request.value(forHTTPHeaderField: "Authorization") == "Bearer stale" {
                return (401, [:], Data(#"{"message":"Bad credentials"}"#.utf8))
            }
            return (200, [:], quota)
        }
        defer { AuthMockProtocol.handler = nil }
        let client = ReleaseClient(session: session())
        var failures: [WatchError] = []
        client.onAuthFailure = { failures.append($0) }
        client.setToken("valid", anonymousReset: nil)

        do {
            _ = try await client.verifyToken("stale")
            XCTFail("Expected unauthorized")
        } catch let error as WatchError {
            XCTAssertEqual(error, .unauthorized)
        }
        XCTAssertTrue(failures.isEmpty)
        XCTAssertEqual(try await client.testToken().remaining, 4999)
        XCTAssertTrue(failures.isEmpty)
    }

    func testTokenTestInvalidatesRejectedToken() async throws {
        AuthMockProtocol.handler = { _ in (401, [:], Data(#"{"message":"Bad credentials"}"#.utf8)) }
        defer { AuthMockProtocol.handler = nil }
        let client = ReleaseClient(session: session())
        var failures: [WatchError] = []
        client.onAuthFailure = { failures.append($0) }
        client.setToken("stale", anonymousReset: nil)

        do {
            _ = try await client.testToken()
            XCTFail("Expected unauthorized")
        } catch let error as WatchError {
            XCTAssertEqual(error, .unauthorized)
        }
        XCTAssertEqual(failures, [.unauthorized])
    }
}
