package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

public class RefreshEndpointMatcherTest extends AbstractTest {

	private static AuthFlowProvider providerWith(List<String> refreshPaths) {
		return new AuthFlowProvider() {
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
			public List<String> refreshPaths() {
				return refreshPaths;
			}
		};
	}

	private static HttpRequest request(String requestLine) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				requestLine + "\r\nHost: example.com\r\n\r\n");
	}

	@Test
	public void matchesTokenRefreshAndCsrfRefreshPaths() {
		AuthFlowProvider provider = providerWith(List.of("/api/auth/refresh", "/api/auth/csrf"));
		assertTrue(RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /api/auth/refresh HTTP/1.1")));
		assertTrue(RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /api/auth/csrf HTTP/1.1")));
	}

	@Test
	public void matchesCaseInsensitivelyAndIgnoresQueryString() {
		AuthFlowProvider provider = providerWith(List.of("/api/auth/refresh", "/api/auth/csrf"));
		assertTrue(RefreshEndpointMatcher.isRefreshEndpoint(provider,
				request("POST /API/AUTH/REFRESH?next=/home HTTP/1.1")));
		assertTrue(RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /api/auth/CSRF HTTP/1.1")));
	}

	@Test
	public void doesNotMatchOtherPaths() {
		AuthFlowProvider provider = providerWith(List.of("/api/auth/refresh", "/api/auth/csrf"));
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /protected HTTP/1.1")));
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /api/auth/csrf-check HTTP/1.1")));
		assertFalse(
				RefreshEndpointMatcher.isRefreshEndpoint(provider, request("GET /api/auth/refresh/extra HTTP/1.1")));
	}

	@Test
	public void skipsNullEntriesAndEmptyPathLists() {
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(providerWith(List.of()),
				request("GET /api/auth/refresh HTTP/1.1")));
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(providerWith(Arrays.asList(null, "/api/auth/refresh")),
				request("GET /other HTTP/1.1")));
		assertTrue(RefreshEndpointMatcher.isRefreshEndpoint(providerWith(Arrays.asList(null, "/api/auth/refresh")),
				request("GET /api/auth/refresh HTTP/1.1")));
	}

	@Test
	public void nullArgumentsAndThrowingProviderAreNotRefreshEndpoints() {
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(null, request("GET /api/auth/refresh HTTP/1.1")));
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(providerWith(List.of("/api/auth/refresh")), null));
		// An anonymous subclass whose refreshPaths throws exercises the fail-safe
		// catch.
		AuthFlowProvider failing = new AuthFlowProvider() {
			@Override
			public String name() {
				return "failing";
			}

			@Override
			public AuthMaterialConfig config() {
				return AuthMaterialConfig.defaults();
			}

			@Override
			public List<String> csrfNameFragments() {
				return List.of();
			}

			@Override
			public Optional<AuthMaterial> extractSession(HttpRequestResponse message) {
				return Optional.empty();
			}

			@Override
			public List<String> refreshPaths() {
				throw new IllegalStateException("boom");
			}
		};
		assertFalse(RefreshEndpointMatcher.isRefreshEndpoint(failing, request("GET /api/auth/refresh HTTP/1.1")));
	}
}
