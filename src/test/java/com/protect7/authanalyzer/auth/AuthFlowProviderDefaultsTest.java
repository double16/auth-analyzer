package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;
import java.util.Optional;

public class AuthFlowProviderDefaultsTest extends AbstractTest {

	private static HttpRequestResponse message(String statusLine) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(statusLine + "\r\n\r\n"));
	}

	private static AuthFlowProvider minimal() {
		return new AuthFlowProvider() {
			@Override
			public String name() {
				return "Minimal";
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
		};
	}

	@Test
	public void defaultsAreNoOps() {
		AuthFlowProvider provider = minimal();
		assertEquals("Minimal", provider.name());
		assertFalse(provider.supportsRefresh());
		assertTrue(provider.requestRefreshTokenValue(message("HTTP/1.1 200 OK")).isEmpty());
		assertTrue(provider.refreshAuthToken(message("HTTP/1.1 401 Unauthorized"), null).isEmpty());
		assertTrue(provider.refreshCsrfToken(message("HTTP/1.1 401 Unauthorized"), null).isEmpty());
		assertTrue(provider.refreshPaths().isEmpty());
		assertTrue(provider.extractResponseUpdate(message("HTTP/1.1 200 OK")).isEmpty());
		provider.close(); // must not throw
		assertNotNull(provider.config());
	}

	@Test
	public void defaultIsUnauthorizedOnlyFor401And403() {
		AuthFlowProvider provider = minimal();
		assertFalse(provider.isUnauthorized(null));
		assertFalse(provider.isUnauthorized(HttpRequestResponse.httpRequestResponse(null, null)));
		assertTrue(provider.isUnauthorized(message("HTTP/1.1 401 Unauthorized")));
		assertTrue(provider.isUnauthorized(message("HTTP/1.1 403 Forbidden")));
		assertFalse(provider.isUnauthorized(message("HTTP/1.1 200 OK")));
		assertFalse(provider.isUnauthorized(message("HTTP/1.1 500 Server Error")));
	}
}
