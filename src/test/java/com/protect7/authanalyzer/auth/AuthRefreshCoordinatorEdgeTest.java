package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

public class AuthRefreshCoordinatorEdgeTest extends AbstractTest {

	private static final AuthMaterial OLD = new AuthMaterial("alice",
			LocatedToken.header("Authorization", "old-auth", true), LocatedToken.cookie("refreshToken", "old-refresh"),
			LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null);

	private static HttpRequest request(String line) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), line
				+ "\r\nHost: example.com\r\nAuthorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh\r\n\r\n");
	}

	private static HttpRequestResponse message(String line) {
		return HttpRequestResponse.httpRequestResponse(request(line),
				HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n"));
	}

	private static class Provider implements AuthFlowProvider {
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
		boolean extractEmpty;
		Optional<String> refreshValue = Optional.of("old-refresh");
		List<String> refreshPaths = List.of("/api/auth/refresh", "/api/auth/csrf");
		AuthMaterial refreshedAuth;
		AuthMaterial refreshedCsrf;
		boolean throwOnRefresh;
		boolean throwOnRefreshPaths;

		Provider() {
			refreshedAuth = new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true),
					LocatedToken.cookie("refreshToken", "new-refresh"), null, null, null);
			refreshedCsrf = new AuthMaterial("alice", LocatedToken.header("Authorization", "new-auth", true), null,
					LocatedToken.header("X-CSRF-Token", "new-csrf", false), null, null);
		}

		@Override
		public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
			return extractEmpty ? Optional.empty() : Optional.of(OLD);
		}

		@Override
		public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
			return refreshValue;
		}

		@Override
		public boolean supportsRefresh() {
			return true;
		}

		@Override
		public boolean isUnauthorized(HttpRequestResponse message) {
			return true;
		}

		@Override
		public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
			if (throwOnRefresh)
				throw new RuntimeException("auth refresh boom");
			return Optional.of(refreshedAuth);
		}

		@Override
		public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
			if (throwOnRefresh)
				throw new RuntimeException("csrf refresh boom");
			return Optional.of(refreshedCsrf);
		}

		@Override
		public List<String> refreshPaths() {
			if (throwOnRefreshPaths)
				throw new RuntimeException("paths boom");
			return refreshPaths;
		}
	}

	private static RequestResender okResender() {
		return request -> HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n"));
	}

	@Test
	public void constructorRejectsNullArguments() {
		SessionRegistry registry = new SessionRegistry();
		assertThrows(IllegalArgumentException.class, () -> new AuthRefreshCoordinator(null, () -> null, okResender()));
		assertThrows(IllegalArgumentException.class, () -> new AuthRefreshCoordinator(registry, null, okResender()));
		assertThrows(IllegalArgumentException.class, () -> new AuthRefreshCoordinator(registry, () -> null, null));
	}

	@Test
	public void nullAndPartialMessagesReturnSafely() {
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(new SessionRegistry(), Provider::new,
				okResender());
		assertNull(coordinator.handleUnauthorized(null, ToolType.REPEATER));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n");
		assertSame(response, coordinator.handleUnauthorized(HttpRequestResponse.httpRequestResponse(null, response),
				ToolType.REPEATER));
		assertNull(coordinator.handleUnauthorized(
				HttpRequestResponse.httpRequestResponse(request("GET /x HTTP/1.1"), null), ToolType.REPEATER));
	}

	@Test
	public void throwingOrNullProviderSupplierReturnsOriginal() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator throwing = new AuthRefreshCoordinator(registry, () -> {
			throw new RuntimeException("supplier boom");
		}, okResender());
		HttpRequestResponse failed = message("GET /x HTTP/1.1");
		assertSame(failed.response(), throwing.handleUnauthorized(failed, ToolType.REPEATER));
		AuthRefreshCoordinator nullProvider = new AuthRefreshCoordinator(registry, () -> null, okResender());
		assertSame(failed.response(), nullProvider.handleUnauthorized(failed, ToolType.REPEATER));
	}

	@Test
	public void emptyRefreshPathsRefreshAndRetry() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		Provider provider = new Provider();
		provider.refreshPaths = List.of();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void refreshPathsThrowingDoesNotAbortRefresh() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		Provider provider = new Provider();
		provider.throwOnRefreshPaths = true;
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		// Refresh-path listing is only used to exclude refresh endpoints, which
		// fail-safes; merging refresh results must not depend on it.
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void refreshPreservesStoredRefreshRequestTemplate() {
		SessionRegistry registry = new SessionRegistry();
		HttpRequest template = request("POST /api/auth/refresh HTTP/1.1");
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", "old-auth", true),
				LocatedToken.cookie("refreshToken", "old-refresh"),
				LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null, "/api/auth/refresh", template,
				"/api/auth/csrf", null));
		Provider provider = new Provider();
		// CSRF path listed first: positional path guessing used to relabel the
		// token refresh and discard the stored template.
		provider.refreshPaths = List.of("/api/auth/csrf", "/api/auth/refresh");
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
		AuthMaterial stored = registry.get("alice").get();
		assertEquals("/api/auth/refresh", stored.getTokenRefreshPath().get());
		assertEquals("/api/auth/csrf", stored.getCsrfRefreshPath().get());
		assertSame(template, stored.getTokenRefreshRequest().get());
	}

	@Test
	public void refreshThrowingReturnsOriginal() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		Provider provider = new Provider();
		provider.throwOnRefresh = true;
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(401, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void unresolvableMaterialRecordsFailureForHintedSession() {
		SessionRegistry registry = new SessionRegistry();
		Provider provider = new Provider();
		provider.extractEmpty = true;
		provider.refreshValue = Optional.empty();
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender(),
				history);
		HttpRequestResponse failed = message("GET /x HTTP/1.1");
		assertSame(failed.response(), coordinator.handleUnauthorized(failed, null, "alice"));
		assertEquals(1, history.size());
		assertEquals(ExchangeRecord.Kind.REFRESH_FAILED, history.snapshot().get(0).kind());
		assertEquals("alice", history.snapshot().get(0).username());
		assertTrue(history.snapshot().get(0).reason().contains("No registry material"));
	}

	@Test
	public void unauthAndInvalidHintsAreNeverRefreshedOrRecorded() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		ExchangeHistory history = new ExchangeHistory();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> new Provider(), okResender(),
				history);
		for (String hint : List.of(AutoTabTitles.UNAUTH, AutoTabTitles.INVALID)) {
			HttpRequestResponse failed = message("GET /x HTTP/1.1");
			assertSame(hint, failed.response(), coordinator.handleUnauthorized(failed, null, hint));
		}
		assertTrue(history.snapshot().isEmpty());
	}

	@Test
	public void csrfRefreshReturningSameMaterialDoesNotUpdateRegistryTwice() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		Provider provider = new Provider();
		// CSRF refresh returns exactly what the auth refresh produced (merged auth
		// already has it)
		provider.refreshedCsrf = provider.refreshedAuth;
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
		assertEquals("new-auth", registry.get("alice").get().getAuthToken());
	}

	@Test
	public void csrfRefreshEmptyStillRetriesWithAuthRefresh() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		Provider provider = new Provider() {
			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.empty();
			}
		};
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void noCurrentMaterialReturnsOriginal() {
		SessionRegistry registry = new SessionRegistry();
		Provider provider = new Provider();
		provider.extractEmpty = true;
		provider.refreshValue = Optional.empty();
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender());
		assertEquals(401, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
		// refresh value present but registry has no match
		provider.refreshValue = Optional.of("unknown-refresh");
		assertEquals(401, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void resenderReturningNullOrResponseLessReturnsOriginal() {
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(OLD);
		AuthRefreshCoordinator nullResend = new AuthRefreshCoordinator(registry, Provider::new, request -> null);
		assertEquals(401, nullResend.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
		AuthRefreshCoordinator responseLess = new AuthRefreshCoordinator(registry, Provider::new,
				request -> HttpRequestResponse.httpRequestResponse(request, null));
		assertEquals(401, responseLess.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
	}

	@Test
	public void staleRetryRecordsHistoryWithOriginalStatus() {
		ExchangeHistory history = new ExchangeHistory();
		SessionRegistry registry = new SessionRegistry();
		registry.updateMaterial(new AuthMaterial("alice", LocatedToken.header("Authorization", "current-auth", true),
				LocatedToken.cookie("refreshToken", "current-refresh"), null, null, null));
		Provider provider = new Provider();
		provider.refreshValue = Optional.of("old-refresh"); // differs from registry's current-refresh
		AuthRefreshCoordinator coordinator = new AuthRefreshCoordinator(registry, () -> provider, okResender(),
				history);
		assertEquals(200, coordinator.handleUnauthorized(message("GET /x HTTP/1.1"), ToolType.REPEATER).statusCode());
		assertEquals(1, history.size());
		assertTrue(history.snapshot().get(0).reason().contains("401"));
	}
}
