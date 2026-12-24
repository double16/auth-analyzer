package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;
import java.util.Optional;

public class SessionKeeperRewriterTest extends AbstractTest {

	private static final AuthMaterial OLD = new AuthMaterial("alice",
			LocatedToken.header("Authorization", "old-auth", true), LocatedToken.cookie("refreshToken", "old-refresh"),
			LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null);

	private static class StubProvider implements AuthFlowProvider {
		boolean extractReturnsMaterial = true;

		@Override
		public String name() {
			return "stub";
		}

		@Override
		public AuthMaterialConfig config() {
			return AuthMaterialConfig.defaults();
		}

		@Override
		public List<String> csrfNameFragments() {
			return List.of("CSRF");
		}

		@Override
		public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
			return extractReturnsMaterial ? Optional.of(OLD) : Optional.empty();
		}

		@Override
		public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
			String cookie = message.request().headerValue("Cookie");
			return cookie != null && cookie.contains("refreshToken=old-refresh")
					? Optional.of("old-refresh")
					: Optional.empty();
		}

		@Override
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh", "/api/auth/csrf");
		}
	}

	private static HttpRequest request(String requestLine, String headers) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		return HttpRequest.httpRequest(service, requestLine + "\r\nHost: example.com\r\n" + headers + "\r\n");
	}

	private static SessionRegistry registryWith(StubProvider provider) {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(provider);
		registry.updateMaterial(OLD);
		return registry;
	}

	@Test
	public void rewritesFromRefreshTokenLookupAndKeepsOtherCookies() {
		SessionRegistry registry = registryWith(new StubProvider());
		HttpRequest rewritten = SessionKeeperRewriter.rewrite(registry, request("GET /protected HTTP/1.1",
				"Authorization: Bearer stale\r\nX-CSRF-Token: stale\r\nCookie: refreshToken=old-refresh; keep=1"));
		assertEquals("Bearer old-auth", rewritten.headerValue("Authorization"));
		assertEquals("old-csrf", rewritten.headerValue("X-CSRF-Token"));
		assertTrue(rewritten.headerValue("Cookie").contains("refreshToken=old-refresh"));
		assertTrue(rewritten.headerValue("Cookie").contains("keep=1"));
	}

	@Test
	public void fallsBackToExtractSession() {
		SessionRegistry registry = registryWith(new StubProvider());
		HttpRequest rewritten = SessionKeeperRewriter.rewrite(registry,
				request("GET /protected HTTP/1.1", "Authorization: Bearer old-auth"));
		assertEquals("Bearer old-auth", rewritten.headerValue("Authorization"));
		// Refresh cookie was absent and must not be added
		assertNull(rewritten.headerValue("Cookie"));
	}

	@Test
	public void doesNotRewriteRefreshEndpoints() {
		SessionRegistry registry = registryWith(new StubProvider());
		HttpRequest original = request("POST /api/auth/refresh HTTP/1.1",
				"Authorization: Bearer stale\r\nCookie: refreshToken=old-refresh");
		assertSame(original, SessionKeeperRewriter.rewrite(registry, original));
	}

	@Test
	public void doesNotRewriteDisabledSession() {
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(new StubProvider());
		// Bob first so alice is not the baseline (baselines cannot be disabled).
		registry.updateMaterial(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true),
				LocatedToken.cookie("refreshToken", "bob-refresh"), null, null, null));
		registry.updateMaterial(OLD);
		registry.setEnabled("alice", false);
		HttpRequest original = request("GET /protected HTTP/1.1", "Cookie: refreshToken=old-refresh");
		assertSame(original, SessionKeeperRewriter.rewrite(registry, original));
	}

	@Test
	public void returnsRequestWhenNoMaterial() {
		StubProvider provider = new StubProvider();
		provider.extractReturnsMaterial = false;
		SessionRegistry registry = new SessionRegistry();
		registry.setProvider(provider);
		HttpRequest original = request("GET /protected HTTP/1.1", "Cookie: refreshToken=unknown");
		assertSame(original, SessionKeeperRewriter.rewrite(registry, original));
	}
}
