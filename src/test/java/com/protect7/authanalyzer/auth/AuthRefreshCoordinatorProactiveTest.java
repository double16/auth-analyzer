package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.Setting;
import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public class AuthRefreshCoordinatorProactiveTest extends AbstractTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(long exp) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url("{\"username\":\"alice\",\"exp\":" + exp + "}") + "."
				+ b64url("sig");
	}

	private static HttpRequest refreshTemplate() {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\nCookie: refreshToken=old-refresh\r\n\r\n");
	}

	private static AuthMaterial material(String authToken, HttpRequest template) {
		return new AuthMaterial("alice", LocatedToken.header("Authorization", authToken, true),
				LocatedToken.cookie("refreshToken", "old-refresh"),
				LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null, "/api/auth/refresh", template, null,
				null);
	}

	private static HttpRequest protectedRequest(String authToken) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + authToken
						+ "\r\nCookie: refreshToken=old-refresh\r\n\r\n");
	}

	private static class Provider implements AuthFlowProvider {
		boolean supportsRefresh = true;
		final AtomicInteger refreshCalls = new AtomicInteger();
		final AtomicInteger csrfCalls = new AtomicInteger();
		AuthMaterial refreshedAuth;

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
			return Optional.empty();
		}

		@Override
		public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
			return Optional.of("old-refresh");
		}

		@Override
		public boolean supportsRefresh() {
			return supportsRefresh;
		}

		@Override
		public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
			refreshCalls.incrementAndGet();
			return Optional.ofNullable(refreshedAuth);
		}

		@Override
		public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
			csrfCalls.incrementAndGet();
			return Optional.empty();
		}

		@Override
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh");
		}
	}

	private StubMontoyaApi api;
	private SessionRegistry registry;
	private Provider provider;
	private AuthRefreshCoordinator coordinator;
	private String expiringToken;
	private String freshToken;
	private AuthMaterial oldMaterial;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		long now = Instant.now().getEpochSecond();
		expiringToken = jwt(now + 30);
		freshToken = jwt(now + 3600);
		oldMaterial = material(expiringToken, refreshTemplate());
		provider = new Provider();
		provider.refreshedAuth = material(freshToken, refreshTemplate());
		registry = new SessionRegistry();
		registry.updateMaterial(oldMaterial);
		coordinator = new AuthRefreshCoordinator(registry, () -> provider, request -> HttpRequestResponse
				.httpRequestResponse(request, HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		setProactive(true);
		AffectedToolSettings.setEnabled(ToolType.REPEATER, true);
		AffectedToolSettings.setEnabled(ToolType.SCANNER, false);
	}

	private void setProactive(boolean enabled) {
		api.preferencesMap.put(Setting.Item.PROACTIVE_JWT_REFRESH.toString(), Boolean.toString(enabled));
	}

	@Test
	public void refreshesExpiringTokenForEnabledToolBeforeSend() {
		Optional<AuthMaterial> result = coordinator.refreshExpiringForRequest(protectedRequest(expiringToken),
				ToolType.REPEATER);
		assertTrue(result.isPresent());
		assertEquals(freshToken, result.get().getAuthToken());
		assertEquals(freshToken, registry.get("alice").get().getAuthToken());
		assertEquals(1, provider.refreshCalls.get());
		assertEquals(0, provider.csrfCalls.get());
	}

	@Test
	public void refreshesAlreadyExpiredToken() {
		String expired = jwt(Instant.now().getEpochSecond() - 10);
		Optional<AuthMaterial> result = coordinator.refreshExpiringForSession("alice", protectedRequest(expired));
		assertTrue(result.isPresent());
		assertEquals(freshToken, result.get().getAuthToken());
	}

	@Test
	public void doesNotRefreshWhenSettingDisabled() {
		setProactive(false);
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshWhenToolDisabled() {
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.SCANNER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshNonExpiringToken() {
		String valid = jwt(Instant.now().getEpochSecond() + 3600);
		registry.updateMaterial(material(valid, refreshTemplate()));
		assertFalse(coordinator.refreshExpiringForRequest(protectedRequest(valid), ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshWithoutRefreshTemplate() {
		registry.updateMaterial(material(expiringToken, null));
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshWhenProviderDoesNotSupportRefresh() {
		provider.supportsRefresh = false;
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshRefreshEndpoints() {
		HttpRequest refreshRequest = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + expiringToken
						+ "\r\nCookie: refreshToken=old-refresh\r\n\r\n");
		assertFalse(coordinator.refreshExpiringForRequest(refreshRequest, ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void doesNotRefreshDisabledSession() {
		registry.updateMaterial(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-auth", true), null,
				null, null, null));
		registry.setBaselineUsername("bob");
		registry.setEnabled("alice", false);
		assertFalse(coordinator.refreshExpiringForSession("alice", protectedRequest(expiringToken)).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void refreshReturningEmptyOrUnchangedIsNoOp() {
		provider.refreshedAuth = null;
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.REPEATER).isPresent());
		provider.refreshedAuth = oldMaterial;
		assertFalse(
				coordinator.refreshExpiringForRequest(protectedRequest(expiringToken), ToolType.REPEATER).isPresent());
		assertEquals(expiringToken, registry.get("alice").get().getAuthToken());
	}

	@Test
	public void sessionLookupMissesReturnEmpty() {
		assertFalse(coordinator.refreshExpiringForSession("nobody", protectedRequest(expiringToken)).isPresent());
		assertFalse(coordinator.refreshExpiringForSession(null, protectedRequest(expiringToken)).isPresent());
		assertFalse(coordinator.refreshExpiringForRequest(null, ToolType.REPEATER).isPresent());
		assertEquals(0, provider.refreshCalls.get());
	}
}
