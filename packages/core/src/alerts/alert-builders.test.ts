import { describe, it, expect } from "vitest";
import {
  resolveSeverity,
  severityFromConfidence,
  buildRiskDescription,
  translateViolations,
  buildNRDAlert,
  buildTyposquatAlert,
  buildAISensitiveAlert,
  buildShadowAIAlert,
  buildExtensionAlert,
  buildDataExfiltrationAlert,
  buildCredentialTheftAlert,
  buildSupplyChainRiskAlert,
  buildPolicyViolationAlert,
  buildTrackingBeaconAlert,
  buildClipboardHijackAlert,
  buildXSSInjectionAlert,
  buildDOMScrapingAlert,
  buildSuspiciousDownloadAlert,
  type NRDAlertParams,
  type TyposquatAlertParams,
  type AISensitiveAlertParams,
  type ShadowAIAlertParams,
  type ExtensionAlertParams,
  type DataExfiltrationAlertParams,
  type CredentialTheftAlertParams,
  type SupplyChainRiskAlertParams,
  type PolicyViolationAlertParams,
  type TrackingBeaconAlertParams,
  type ClipboardHijackAlertParams,
  type XSSInjectionAlertParams,
  type DOMScrapingAlertParams,
  type SuspiciousDownloadAlertParams,
  buildOpenRedirectAlert,
  type OpenRedirectAlertParams,
  buildGeolocationAccessAlert,
  buildWebSocketConnectionAlert,
  buildSendBeaconAlert,
  buildMediaCaptureAlert,
  buildStorageExfiltrationAlert,
  buildDNSPrefetchLeakAlert,
  buildCacheAPIAbuseAlert,
  buildFetchExfiltrationAlert,
  buildWASMExecutionAlert,
  buildIntersectionObserverAlert,
  buildIndexedDBAbuseAlert,
  buildHistoryManipulationAlert,
  buildEventSourceChannelAlert,
  buildDLPPIIDetectedAlert,
} from "./alert-builders.js";

// ============================================================================
// Severity Resolution Tests
// ============================================================================

describe("resolveSeverity", () => {
  it("returns first matching severity", () => {
    const severity = resolveSeverity(
      [
        [false, "critical"],
        [true, "high"],
        [true, "medium"],
      ],
      "low"
    );
    expect(severity).toBe("high");
  });

  it("returns default when no condition matches", () => {
    const severity = resolveSeverity(
      [
        [false, "critical"],
        [false, "high"],
      ],
      "low"
    );
    expect(severity).toBe("low");
  });

  it("handles empty conditions array", () => {
    const severity = resolveSeverity([], "medium");
    expect(severity).toBe("medium");
  });
});

describe("severityFromConfidence", () => {
  it("returns critical when confidence is high", () => {
    const severity = severityFromConfidence("high", "critical", "medium");
    expect(severity).toBe("critical");
  });

  it("returns default for medium confidence", () => {
    const severity = severityFromConfidence("medium", "critical", "medium");
    expect(severity).toBe("medium");
  });

  it("returns default for low confidence", () => {
    const severity = severityFromConfidence("low", "critical", "medium");
    expect(severity).toBe("medium");
  });

  it("returns default for unknown confidence", () => {
    const severity = severityFromConfidence("unknown", "critical", "medium");
    expect(severity).toBe("medium");
  });
});

// ============================================================================
// Description Building Tests
// ============================================================================

describe("buildRiskDescription", () => {
  it("joins descriptions from true conditions", () => {
    const description = buildRiskDescription([
      [true, "risk A"],
      [true, "risk B"],
      [false, "risk C"],
    ]);
    expect(description).toBe("risk A, risk B");
  });

  it("uses custom separator", () => {
    const description = buildRiskDescription(
      [
        [true, "risk A"],
        [true, "risk B"],
      ],
      " | "
    );
    expect(description).toBe("risk A | risk B");
  });

  it("returns fallback when no conditions are true", () => {
    const description = buildRiskDescription(
      [
        [false, "risk A"],
        [false, "risk B"],
      ],
      ", ",
      "no risks"
    );
    expect(description).toBe("no risks");
  });

  it("returns empty string as default fallback", () => {
    const description = buildRiskDescription([
      [false, "risk A"],
      [false, "risk B"],
    ]);
    expect(description).toBe("");
  });

  it("handles empty conditions array", () => {
    const description = buildRiskDescription([], ", ", "default");
    expect(description).toBe("default");
  });
});

describe("translateViolations", () => {
  it("translates known violation codes", () => {
    const translated = translateViolations([
      "missing_privacy_policy",
      "missing_cookie_banner",
    ]);
    expect(translated).toEqual([
      "プライバシーポリシーなし",
      "クッキーバナーなし",
    ]);
  });

  it("keeps unknown violations as-is", () => {
    const translated = translateViolations([
      "missing_privacy_policy",
      "unknown_violation",
    ]);
    expect(translated).toEqual([
      "プライバシーポリシーなし",
      "unknown_violation",
    ]);
  });

  it("handles empty array", () => {
    const translated = translateViolations([]);
    expect(translated).toEqual([]);
  });
});

// ============================================================================
// Alert Builder Tests
// ============================================================================

describe("buildNRDAlert", () => {
  it("builds NRD alert with high confidence", () => {
    const params: NRDAlertParams = {
      domain: "newdomain.com",
      domainAge: 5,
      registrationDate: "2025-02-04",
      confidence: "high",
    };
    const alert = buildNRDAlert(params);

    expect(alert.category).toBe("nrd");
    expect(alert.severity).toBe("high");
    expect(alert.title).toBe("NRD検出: newdomain.com");
    expect(alert.domain).toBe("newdomain.com");
    expect(alert.details.type).toBe("nrd");
  });

  it("builds NRD alert with null domain age", () => {
    const params: NRDAlertParams = {
      domain: "newdomain.com",
      domainAge: null,
      registrationDate: null,
      confidence: "medium",
    };
    const alert = buildNRDAlert(params);

    expect(alert.severity).toBe("medium");
    expect(alert.description).toContain("日数不明");
  });

  it("builds NRD alert with low confidence", () => {
    const params: NRDAlertParams = {
      domain: "domain.com",
      domainAge: 1,
      registrationDate: "2025-02-08",
      confidence: "low",
    };
    const alert = buildNRDAlert(params);

    expect(alert.severity).toBe("medium");
  });
});

describe("buildTyposquatAlert", () => {
  it("builds typosquat alert with high confidence", () => {
    const params: TyposquatAlertParams = {
      domain: "googel.com",
      targetDomain: "google.com",
      homoglyphCount: 1,
      confidence: "high",
    };
    const alert = buildTyposquatAlert(params);

    expect(alert).not.toBeNull();
    expect(alert!.category).toBe("typosquat");
    expect(alert!.severity).toBe("critical");
    expect(alert!.description).toContain("google.com");
  });

  it("returns null for 'none' confidence", () => {
    const params: TyposquatAlertParams = {
      domain: "example.com",
      homoglyphCount: 0,
      confidence: "none",
    };
    const alert = buildTyposquatAlert(params);

    expect(alert).toBeNull();
  });

  it("builds typosquat alert without target domain", () => {
    const params: TyposquatAlertParams = {
      domain: "exampl.com",
      homoglyphCount: 2,
      confidence: "medium",
    };
    const alert = buildTyposquatAlert(params);

    expect(alert).not.toBeNull();
    expect(alert!.description).toContain("ホモグリフ 2個検出");
  });
});

describe("buildAISensitiveAlert", () => {
  it("builds alert with credentials", () => {
    const params: AISensitiveAlertParams = {
      domain: "example.com",
      provider: "ChatGPT",
      model: "gpt-4",
      dataTypes: ["credentials", "personal_info"],
    };
    const alert = buildAISensitiveAlert(params);

    expect(alert.severity).toBe("critical");
    expect(alert.description).toContain("ChatGPT");
    expect(alert.description).toContain("credentials");
  });

  it("builds alert without credentials", () => {
    const params: AISensitiveAlertParams = {
      domain: "example.com",
      provider: "Claude",
      dataTypes: ["email"],
    };
    const alert = buildAISensitiveAlert(params);

    expect(alert.severity).toBe("high");
  });

  it("handles empty data types", () => {
    const params: AISensitiveAlertParams = {
      domain: "example.com",
      provider: "Gemini",
      dataTypes: [],
    };
    const alert = buildAISensitiveAlert(params);

    expect(alert.description).toContain("不明なデータ");
  });
});

describe("buildShadowAIAlert", () => {
  it("builds alert for unknown provider", () => {
    const params: ShadowAIAlertParams = {
      domain: "example.com",
      provider: "unknown",
      providerDisplayName: "Unknown AI",
      category: "specialized",
      riskLevel: "high",
      confidence: "high",
    };
    const alert = buildShadowAIAlert(params);

    expect(alert.severity).toBe("high");
    expect(alert.title).toContain("未知のAIサービス検出");
  });

  it("builds alert for known provider", () => {
    const params: ShadowAIAlertParams = {
      domain: "example.com",
      provider: "claude",
      providerDisplayName: "Claude",
      category: "major",
      riskLevel: "low",
      confidence: "high",
    };
    const alert = buildShadowAIAlert(params);

    expect(alert.title).toContain("Shadow AI検出: Claude");
  });

  it("sets high severity for high risk level", () => {
    const params: ShadowAIAlertParams = {
      domain: "example.com",
      provider: "openai",
      providerDisplayName: "OpenAI",
      category: "enterprise",
      riskLevel: "high",
      confidence: "medium",
    };
    const alert = buildShadowAIAlert(params);

    expect(alert.severity).toBe("high");
  });
});

describe("buildExtensionAlert", () => {
  it("builds extension alert with flags", () => {
    const params: ExtensionAlertParams = {
      extensionId: "abcdef123456",
      extensionName: "Suspicious Extension",
      riskLevel: "critical",
      riskScore: 85,
      flags: ["data_theft", "tracking"],
      requestCount: 100,
      targetDomains: ["example.com", "bank.com"],
    };
    const alert = buildExtensionAlert(params);

    expect(alert.category).toBe("extension");
    expect(alert.severity).toBe("critical");
    expect(alert.description).toContain("data_theft");
  });

  it("falls back to risk score when no flags", () => {
    const params: ExtensionAlertParams = {
      extensionId: "xyz789",
      extensionName: "Test Extension",
      riskLevel: "high",
      riskScore: 70,
      flags: [],
      requestCount: 50,
      targetDomains: ["example.com"],
    };
    const alert = buildExtensionAlert(params);

    expect(alert.description).toContain("リスクスコア: 70");
  });
});

describe("buildDataExfiltrationAlert", () => {
  it("builds critical alert for large data transfer", () => {
    const params: DataExfiltrationAlertParams = {
      sourceDomain: "example.com",
      targetDomain: "attacker.com",
      bodySize: 600000,
      method: "POST",
      initiator: "unknown",
    };
    const alert = buildDataExfiltrationAlert(params);

    expect(alert.severity).toBe("critical");
    expect(alert.description).toContain("586KB");
  });

  it("builds high alert for normal data transfer", () => {
    const params: DataExfiltrationAlertParams = {
      sourceDomain: "example.com",
      targetDomain: "cdn.example.com",
      bodySize: 100000,
      method: "GET",
      initiator: "fetch",
    };
    const alert = buildDataExfiltrationAlert(params);

    expect(alert.severity).toBe("high");
    expect(alert.description).toContain("98KB");
  });
});

describe("buildCredentialTheftAlert", () => {
  it("builds critical alert for insecure protocol", () => {
    const params: CredentialTheftAlertParams = {
      sourceDomain: "example.com",
      targetDomain: "attacker.com",
      formAction: "http://attacker.com/collect",
      isSecure: false,
      isCrossOrigin: true,
      fieldType: "password",
      risks: ["insecure_protocol"],
    };
    const alert = buildCredentialTheftAlert(params);

    expect(alert.severity).toBe("critical");
    expect(alert.description).toContain("非HTTPS通信");
  });

  it("builds high alert for cross-origin", () => {
    const params: CredentialTheftAlertParams = {
      sourceDomain: "example.com",
      targetDomain: "other.com",
      formAction: "https://other.com/submit",
      isSecure: true,
      isCrossOrigin: true,
      fieldType: "username",
      risks: [],
    };
    const alert = buildCredentialTheftAlert(params);

    expect(alert.severity).toBe("high");
    expect(alert.description).toContain("クロスオリジン送信");
  });
});

describe("buildSupplyChainRiskAlert", () => {
  it("builds high alert for CDN without SRI", () => {
    const params: SupplyChainRiskAlertParams = {
      pageDomain: "example.com",
      resourceUrl: "https://cdn.jsdelivr.net/library.js",
      resourceDomain: "cdn.jsdelivr.net",
      resourceType: "script",
      hasIntegrity: false,
      hasCrossorigin: true,
      isCDN: true,
      risks: [],
    };
    const alert = buildSupplyChainRiskAlert(params);

    expect(alert.severity).toBe("high");
    expect(alert.description).toContain("SRIなし");
  });

  it("builds medium alert for local resource", () => {
    const params: SupplyChainRiskAlertParams = {
      pageDomain: "example.com",
      resourceUrl: "https://example.com/script.js",
      resourceDomain: "example.com",
      resourceType: "script",
      hasIntegrity: true,
      hasCrossorigin: false,
      isCDN: false,
      risks: [],
    };
    const alert = buildSupplyChainRiskAlert(params);

    expect(alert.severity).toBe("medium");
  });
});

describe("buildPolicyViolationAlert", () => {
  it("builds medium alert for warn action", () => {
    const params: PolicyViolationAlertParams = {
      domain: "example.com",
      ruleId: "rule-1",
      ruleName: "Warn Malicious Sites",
      ruleType: "domain",
      action: "warn",
      matchedPattern: "*.malicious.com",
      target: "evil.malicious.com",
    };
    const alert = buildPolicyViolationAlert(params);

    expect(alert).not.toBeNull();
    expect(alert!.severity).toBe("medium");
    expect(alert!.title).toContain("警告");
  });

  it("returns null for allow action", () => {
    const params: PolicyViolationAlertParams = {
      domain: "example.com",
      ruleId: "rule-2",
      ruleName: "Allow Work Sites",
      ruleType: "domain",
      action: "allow",
      matchedPattern: "*.company.com",
      target: "tools.company.com",
    };
    const alert = buildPolicyViolationAlert(params);

    expect(alert).toBeNull();
  });

  it("builds medium alert for warn action", () => {
    const params: PolicyViolationAlertParams = {
      domain: "example.com",
      ruleId: "rule-3",
      ruleName: "Warn AI Services",
      ruleType: "ai",
      action: "warn",
      matchedPattern: "*.openai.com",
      target: "chat.openai.com",
    };
    const alert = buildPolicyViolationAlert(params);

    expect(alert!.severity).toBe("medium");
  });
});

describe("buildTrackingBeaconAlert", () => {
  it("builds tracking beacon alert", () => {
    const params: TrackingBeaconAlertParams = {
      sourceDomain: "example.com",
      targetDomain: "analytics.com",
      url: "https://analytics.com/beacon?id=123",
      bodySize: 100,
      initiator: "image",
    };
    const alert = buildTrackingBeaconAlert(params);

    expect(alert.category).toBe("tracking_beacon");
    expect(alert.severity).toBe("medium");
  });
});

describe("buildClipboardHijackAlert", () => {
  it("builds clipboard hijack alert", () => {
    const params: ClipboardHijackAlertParams = {
      domain: "example.com",
      cryptoType: "Bitcoin",
      textPreview: "1A1z7agoat4...",
    };
    const alert = buildClipboardHijackAlert(params);

    expect(alert.category).toBe("clipboard_hijack");
    expect(alert.severity).toBe("critical");
  });
});

describe("buildXSSInjectionAlert", () => {
  it("builds XSS injection alert", () => {
    const params: XSSInjectionAlertParams = {
      domain: "example.com",
      injectionType: "DOM",
      payloadPreview: "<img src=x onerror=alert(1)>",
    };
    const alert = buildXSSInjectionAlert(params);

    expect(alert.category).toBe("xss_injection");
    expect(alert.severity).toBe("critical");
  });
});

describe("buildDOMScrapingAlert", () => {
  it("builds DOM scraping alert", () => {
    const params: DOMScrapingAlertParams = {
      domain: "example.com",
      selector: ".credit-card",
      callCount: 50,
    };
    const alert = buildDOMScrapingAlert(params);

    expect(alert.category).toBe("dom_scraping");
    expect(alert.severity).toBe("medium");
  });
});

describe("buildSuspiciousDownloadAlert", () => {
  it("builds critical alert for executable", () => {
    const params: SuspiciousDownloadAlertParams = {
      domain: "example.com",
      downloadType: "executable",
      filename: "installer.exe",
      extension: ".exe",
      size: 5242880,
      mimeType: "application/octet-stream",
    };
    const alert = buildSuspiciousDownloadAlert(params);

    expect(alert.severity).toBe("critical");
  });

  it("builds high alert for non-executable", () => {
    const params: SuspiciousDownloadAlertParams = {
      domain: "example.com",
      downloadType: "document",
      filename: "document.pdf",
      extension: ".pdf",
      size: 1048576,
      mimeType: "application/pdf",
    };
    const alert = buildSuspiciousDownloadAlert(params);

    expect(alert.severity).toBe("high");
  });

  it("handles case-insensitive extensions", () => {
    const params: SuspiciousDownloadAlertParams = {
      domain: "example.com",
      downloadType: "executable",
      filename: "setup.MSI",
      extension: ".MSI",
      size: 1048576,
      mimeType: "application/octet-stream",
    };
    const alert = buildSuspiciousDownloadAlert(params);

    expect(alert.severity).toBe("critical");
  });

  it("handles empty extension", () => {
    const params: SuspiciousDownloadAlertParams = {
      domain: "example.com",
      downloadType: "file",
      filename: "unknown",
      extension: "",
      size: 100000,
      mimeType: "application/octet-stream",
    };
    const alert = buildSuspiciousDownloadAlert(params);

    expect(alert.severity).toBe("high");
  });
});

// ============================================================================
// Open Redirect Alert Tests
// ============================================================================

describe("buildOpenRedirectAlert", () => {
  it("builds alert with high severity for external redirect", () => {
    const params: OpenRedirectAlertParams = {
      domain: "example.com",
      redirectUrl: "https://evil.com/phish",
      parameterName: "redirect",
      isExternal: true,
    };
    const alert = buildOpenRedirectAlert(params)!;

    expect(alert).not.toBeNull();
    expect(alert.category).toBe("open_redirect");
    expect(alert.severity).toBe("high");
    expect(alert.details).toEqual({
      type: "open_redirect",
      domain: "example.com",
      redirectUrl: "https://evil.com/phish",
      parameterName: "redirect",
      isExternal: true,
    });
  });

  it("builds alert with medium severity for same-origin redirect", () => {
    const params: OpenRedirectAlertParams = {
      domain: "example.com",
      redirectUrl: "https://example.com/other",
      parameterName: "next",
      isExternal: false,
    };
    const alert = buildOpenRedirectAlert(params)!;

    expect(alert).not.toBeNull();
    expect(alert.severity).toBe("medium");
  });

  it("includes parameter name in description", () => {
    const params: OpenRedirectAlertParams = {
      domain: "example.com",
      redirectUrl: "https://evil.com",
      parameterName: "return_url",
      isExternal: true,
    };
    const alert = buildOpenRedirectAlert(params)!;

    expect(alert.title).toContain("example.com");
    expect(alert.description).toContain("return_url");
  });
});

// ============================================================================
// Browser API Alert Tests
// ============================================================================

describe("buildGeolocationAccessAlert", () => {
  it.each([
    [true, "high", "getCurrentPosition（高精度）で位置情報を取得"],
    [false, "medium", "getCurrentPositionで位置情報を取得"],
  ])("highAccuracy=%s gives %s severity", (highAccuracy, severity, description) => {
    expect(
      buildGeolocationAccessAlert({
        domain: "example.com",
        method: "getCurrentPosition",
        highAccuracy,
      })
    ).toMatchObject({
      category: "geolocation_access",
      severity,
      description,
      details: { type: "geolocation_access", highAccuracy },
    });
  });
});

describe("buildWebSocketConnectionAlert", () => {
  it.each([
    [true, "high", "外部ホストws.example.netへのWebSocket接続"],
    [false, "medium", "ws.example.netへのWebSocket接続"],
  ])("isExternal=%s gives %s severity", (isExternal, severity, description) => {
    expect(
      buildWebSocketConnectionAlert({
        domain: "example.com",
        hostname: "ws.example.net",
        wsUrl: "wss://ws.example.net/socket",
        isExternal,
      })
    ).toMatchObject({
      category: "websocket_connection",
      severity,
      description,
      details: { wsUrl: "wss://ws.example.net/socket", isExternal },
    });
  });
});

describe("buildSendBeaconAlert", () => {
  it.each([
    [1024, "medium"],
    [1025, "high"],
  ])("%i bytes gives %s severity", (dataSize, severity) => {
    expect(
      buildSendBeaconAlert({
        domain: "example.com",
        url: "https://collect.example.net/b",
        dataSize,
      })
    ).toMatchObject({
      category: "send_beacon",
      severity,
      title: "Beacon送信検出: collect.example.net",
      details: { targetDomain: "collect.example.net", dataSize },
    });
  });

  it("falls back to the page domain when the URL is malformed", () => {
    const alert = buildSendBeaconAlert({
      domain: "example.com",
      url: "not a url",
      dataSize: 10,
    })!;

    expect(alert.title).toBe("Beacon送信検出: example.com");
    expect(alert.description).toContain("不明なホスト");
    expect(alert.details).toMatchObject({ targetDomain: "" });
  });
});

describe("buildMediaCaptureAlert", () => {
  it.each([
    ["getDisplayMedia", true, false, "critical", "画面へのアクセスを要求"],
    ["getUserMedia", true, true, "high", "カメラ・マイクへのアクセスを要求"],
    ["getUserMedia", false, true, "high", "マイクへのアクセスを要求"],
  ])(
    "%s (video=%s, audio=%s) gives %s severity",
    (method, video, audio, severity, description) => {
      expect(
        buildMediaCaptureAlert({ domain: "example.com", method, video, audio })
      ).toMatchObject({ category: "media_capture", severity, description });
    }
  );
});

describe("buildStorageExfiltrationAlert", () => {
  const params = {
    domain: "example.com",
    storageType: "localStorage",
    accessCount: 50,
  };

  it("raises severity and names the caller for third-party access", () => {
    expect(
      buildStorageExfiltrationAlert({
        ...params,
        callerOrigin: "https://tracker.example.net",
        partyContext: "third-party",
      })
    ).toMatchObject({
      category: "storage_exfiltration",
      severity: "high",
      title: "ストレージ大量アクセス検出: example.com（3rd-party）",
      description:
        "localStorageに短時間で50回アクセス from https://tracker.example.net",
    });
  });

  it("labels first-party access with medium severity", () => {
    expect(
      buildStorageExfiltrationAlert({ ...params, partyContext: "first-party" })
    ).toMatchObject({
      severity: "medium",
      title: "ストレージ大量アクセス検出: example.com（1st-party）",
    });
  });

  it("omits an unknown caller and party", () => {
    expect(
      buildStorageExfiltrationAlert({
        ...params,
        callerOrigin: "unknown",
        partyContext: "unknown",
      })
    ).toMatchObject({
      severity: "medium",
      title: "ストレージ大量アクセス検出: example.com",
      description: "localStorageに短時間で50回アクセス",
    });
  });
});

describe("buildDNSPrefetchLeakAlert", () => {
  it.each([
    ["https://leak.example.net/x", "leak.example.net"],
    ["//leak.example.net/x", "leak.example.net"],
    ["leak.example.net", "leak.example.net"],
    ["", ""],
  ])("resolves the target of %j as %j", (href, targetDomain) => {
    const alert = buildDNSPrefetchLeakAlert({
      domain: "example.com",
      rel: "dns-prefetch",
      href,
    })!;

    expect(alert.category).toBe("dns_prefetch_leak");
    expect(alert.details).toMatchObject({ href, targetDomain });
    expect(alert.description).toContain(targetDomain || "外部ドメイン");
  });
});

describe("buildCacheAPIAbuseAlert", () => {
  const params = { domain: "example.com", cacheName: "v1" };

  it("rates a cache write as high and reports its URL", () => {
    expect(
      buildCacheAPIAbuseAlert({ ...params, operation: "put", url: "/data" })
    ).toMatchObject({
      category: "cache_api_abuse",
      severity: "high",
      description: "キャッシュ「v1」にデータを書き込みました（URL: /data）",
    });
  });

  it("reports an unknown URL for a cache write without one", () => {
    expect(
      buildCacheAPIAbuseAlert({ ...params, operation: "put" })!.description
    ).toContain("URL: 不明");
  });

  it("rates opening a cache as medium", () => {
    expect(
      buildCacheAPIAbuseAlert({ ...params, operation: "open" })
    ).toMatchObject({
      severity: "medium",
      description: "Cache APIで「v1」を開きました",
    });
  });
});

describe("buildFetchExfiltrationAlert", () => {
  const params = {
    domain: "example.com",
    url: "https://collect.example.net/x",
    mode: "cors",
    reason: "large_body",
  };

  it("rates a cross-origin no-cors fetch as high", () => {
    expect(
      buildFetchExfiltrationAlert({
        ...params,
        mode: "no-cors",
        reason: "cross_origin_no_cors",
      })
    ).toMatchObject({
      category: "fetch_exfiltration",
      severity: "high",
      description: "no-corsモードでクロスオリジンfetch: collect.example.net",
    });
  });

  it("reports the body size for other fetches", () => {
    expect(
      buildFetchExfiltrationAlert({ ...params, bodySize: 2048 })
    ).toMatchObject({
      severity: "medium",
      title: "fetchによるデータ流出を検出: collect.example.net",
      description:
        "クロスオリジンfetchで2048バイトのデータをcollect.example.netに送信",
    });
  });

  it("handles a malformed URL and a missing body size", () => {
    expect(
      buildFetchExfiltrationAlert({ ...params, url: "not a url" })
    ).toMatchObject({
      title: "fetchによるデータ流出を検出: example.com",
      description:
        "クロスオリジンfetchで0バイトのデータを不明なホストに送信",
      details: { targetDomain: "" },
    });
  });
});

describe("buildWASMExecutionAlert", () => {
  it.each([
    [512, "WebAssembly.instantiate（512バイト）が呼び出されました"],
    [0, "WebAssembly.instantiate（0バイト）が呼び出されました"],
    [null, "WebAssembly.instantiateが呼び出されました"],
  ])("describes byteLength=%s", (byteLength, description) => {
    expect(
      buildWASMExecutionAlert({
        domain: "example.com",
        method: "instantiate",
        byteLength,
      })
    ).toMatchObject({
      category: "wasm_execution",
      severity: "high",
      description,
    });
  });
});

describe("buildIntersectionObserverAlert", () => {
  it.each([
    [5, "low", "IntersectionObserverが生成されました"],
    [6, "medium", "6個の要素を一括監視（バルクサーベイランスパターン）"],
  ])("%i observed elements gives %s severity", (observedCount, severity, description) => {
    expect(
      buildIntersectionObserverAlert({ domain: "example.com", observedCount })
    ).toMatchObject({
      category: "intersection_observer",
      severity,
      description,
    });
  });
});

describe("buildIndexedDBAbuseAlert", () => {
  it.each([
    [2, "データベース「store」（バージョン2）を開きました"],
    [null, "データベース「store」を開きました"],
  ])("describes version=%s", (version, description) => {
    const alert = buildIndexedDBAbuseAlert({
      domain: "example.com",
      dbName: "store",
      version,
    })!;

    expect(alert.category).toBe("indexeddb_abuse");
    expect(alert.severity).toBe("medium");
    expect(alert.description).toContain(description);
  });
});

describe("buildHistoryManipulationAlert", () => {
  it.each([
    ["https://bank.example.net/login", true, "high"],
    ["https://bank.example.net/login", false, "medium"],
    ["/relative", true, "low"],
    ["javascript:void(0)", true, "low"],
    [null, true, "low"],
  ])("url=%s hasState=%s gives %s severity", (url, hasState, severity) => {
    expect(
      buildHistoryManipulationAlert({
        domain: "example.com",
        method: "pushState",
        url,
        hasState,
      })
    ).toMatchObject({
      category: "history_manipulation",
      severity,
      details: { url, hasState },
    });
  });

  it("describes the new URL and the attached state", () => {
    const params = { domain: "example.com", method: "pushState" };

    expect(
      buildHistoryManipulationAlert({ ...params, url: "/next", hasState: true })!
        .description
    ).toBe("history.pushStateでURLを「/next」に変更（状態データあり）");
    expect(
      buildHistoryManipulationAlert({ ...params, url: null, hasState: false })!
        .description
    ).toBe("history.pushStateが呼び出されました");
  });
});

describe("buildEventSourceChannelAlert", () => {
  it.each([
    ["https://c2.example.net/stream", true, "high"],
    ["https://example.com/stream", false, "medium"],
    ["/stream", false, "medium"],
  ])("url=%s gives isExternal=%s and %s severity", (url, isExternal, severity) => {
    const alert = buildEventSourceChannelAlert({ domain: "example.com", url })!;

    expect(alert.category).toBe("eventsource_channel");
    expect(alert.severity).toBe(severity);
    expect(alert.details).toMatchObject({ url, isExternal });
    expect(alert.description).toContain(isExternal ? "c2.example.net" : url);
  });
});

describe("buildDLPPIIDetectedAlert", () => {
  it.each([
    ["clipboard", "クリップボード"],
    ["form", "フォーム"],
    ["ai_prompt", "AIプロンプト"],
  ] as const)("labels the %s context", (scanContext, label) => {
    expect(
      buildDLPPIIDetectedAlert({
        domain: "example.com",
        scanContext,
        entityTypes: ["EMAIL", "PHONE"],
        entityCount: 3,
        language: "ja",
      })
    ).toMatchObject({
      category: "dlp_pii_detected",
      severity: "high",
      title: `PII検出（${label}）: example.com`,
      description: `${label}から3件の個人情報を検出: EMAIL, PHONE`,
    });
  });

  it.each([
    "MY_NUMBER",
    "CREDIT_CARD",
    "BANK_ACCOUNT",
    "PASSPORT",
    "DRIVER_LICENSE",
    "HEALTH_INSURANCE",
  ])("rates %s as critical even alongside lower-risk entities", (entityType) => {
    expect(
      buildDLPPIIDetectedAlert({
        domain: "example.com",
        scanContext: "form",
        entityTypes: ["EMAIL", entityType],
        entityCount: 2,
        language: "ja",
      })!.severity
    ).toBe("critical");
  });
});
