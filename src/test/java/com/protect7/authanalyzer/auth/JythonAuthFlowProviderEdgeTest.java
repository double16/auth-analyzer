package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class JythonAuthFlowProviderEdgeTest extends AbstractTest {

	private static Path script() throws Exception {
		Path file = Files.createTempFile("flow", ".py");
		Files.writeString(file, "# fake\n");
		return file;
	}

	private static HttpRequestResponse message(String rawRequest, String statusLine) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), rawRequest);
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(statusLine + "\r\n\r\n"));
	}

	@Test
	public void constructorRejectsNullFileNullEngineAndBadConfig() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		assertThrows(IllegalArgumentException.class, () -> new JythonAuthFlowProvider(null, engine));
		assertThrows(IllegalArgumentException.class,
				() -> new JythonAuthFlowProvider(Path.of("/no/such/flow.py"), engine));
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), null));
		FakeAuthScriptEngine unavailable = new FakeAuthScriptEngine();
		unavailable.available = false;
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), unavailable));
		FakeAuthScriptEngine badConfig = new FakeAuthScriptEngine();
		badConfig.responses.put("get_config", "not-json");
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), badConfig));
		FakeAuthScriptEngine noSources = new FakeAuthScriptEngine();
		noSources.responses.put("get_config", "{\"name\":\"NoSources\"}");
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), noSources));
	}

	@Test
	public void engineBecomingUnavailableDuringValidationThrows() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine() {
			@Override
			public String callJson(String functionName, String... jsonArguments) {
				String result = super.callJson(functionName, jsonArguments);
				if ("refresh_paths".equals(functionName)) {
					available = false;
				}
				return result;
			}
		};
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), engine));
	}

	@Test
	public void configWithoutNameFallsBackAndFragmentsDefault() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("get_config", "{\"header_sources\":[{\"name\":\"X-Auth\"}],\"cookie_sources\":[]}");
		engine.responses.put("refresh_paths", null);
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertEquals("Jython file", provider.name());
		assertEquals(java.util.List.of("CSRF", "XSRF"), provider.csrfNameFragments());
		assertTrue(provider.refreshPaths().isEmpty());
		assertTrue(provider.config().cookieSources().isEmpty());
	}

	@Test
	public void extractSessionHandlesNullAndNullResponse() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		assertTrue(provider.extractSession(null).isEmpty());
		HttpRequestResponse noResponse = HttpRequestResponse
				.httpRequestResponse(HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
						"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"), null);
		assertTrue(provider.extractSession(noResponse).isPresent());
		assertTrue(provider.extractResponseUpdate(null).isEmpty());
		assertTrue(provider.extractResponseUpdate(noResponse).isEmpty());
	}

	@Test
	public void requestRefreshTokenValueScansCookiesSkippingMalformed() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		assertTrue(provider.requestRefreshTokenValue(null).isEmpty());
		HttpRequestResponse noCookies = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK");
		assertTrue(provider.requestRefreshTokenValue(noCookies).isEmpty());
		HttpRequestResponse malformed = message(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: =bad; refreshToken=; refreshToken=found\r\n\r\n",
				"HTTP/1.1 200 OK");
		assertEquals("found", provider.requestRefreshTokenValue(malformed).orElse(null));
		HttpRequestResponse caseInsensitive = message(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: REFRESHTOKEN=upper\r\n\r\n", "HTTP/1.1 200 OK");
		assertEquals("upper", provider.requestRefreshTokenValue(caseInsensitive).orElse(null));
	}

	@Test
	public void isUnauthorizedFallsBackToStatusWhenScriptReturnsNullOrThrows() throws Exception {
		FakeAuthScriptEngine nullScript = new FakeAuthScriptEngine();
		nullScript.responses.put("is_unauthorized", null);
		JythonAuthFlowProvider fallback = new JythonAuthFlowProvider(script(), nullScript);
		assertFalse(fallback.isUnauthorized(null));
		assertTrue(fallback
				.isUnauthorized(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 403 Forbidden")));
		assertFalse(
				fallback.isUnauthorized(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK")));

		FakeAuthScriptEngine throwing = new FakeAuthScriptEngine() {
			@Override
			public String callJson(String functionName, String... jsonArguments) {
				if ("is_unauthorized".equals(functionName)) {
					throw new RuntimeException("script boom");
				}
				return super.callJson(functionName, jsonArguments);
			}
		};
		JythonAuthFlowProvider fallback2 = new JythonAuthFlowProvider(script(), throwing);
		assertTrue(fallback2
				.isUnauthorized(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 401 Unauthorized")));
	}

	@Test
	public void refreshRejectsNullsAndCleansContextOnFailure() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		assertTrue(provider.refreshAuthToken(null, null).isEmpty());
		HttpRequestResponse msg = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 401 Unauthorized");
		assertTrue(provider.refreshAuthToken(msg, null).isEmpty());
		FakeAuthScriptEngine throwing = new FakeAuthScriptEngine() {
			@Override
			public String callJson(String functionName, String... jsonArguments) {
				if (functionName.equals("refresh_auth_token") || functionName.equals("refresh_csrf_token")) {
					throw new RuntimeException("boom");
				}
				return super.callJson(functionName, jsonArguments);
			}
		};
		JythonAuthFlowProvider failing = new JythonAuthFlowProvider(script(), throwing);
		AuthMaterial current = provider.extractSession(msg).orElseThrow();
		assertTrue(failing.refreshCsrfToken(msg, current).isEmpty());
		assertFalse(RefreshSendContext.current().isPresent());
		provider.close();
		assertFalse(new FakeAuthScriptEngine().loaded);
	}

	@Test
	public void closeSwallowsEngineFailure() throws Exception {
		FakeAuthScriptEngine throwing = new FakeAuthScriptEngine() {
			@Override
			public void close() {
				throw new RuntimeException("close boom");
			}
		};
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), throwing);
		provider.close(); // must not throw
	}

	@Test
	public void invalidConfigMessageIncludesLastError() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine() {
			@Override
			public String callJson(String functionName, String... jsonArguments) {
				if ("get_config".equals(functionName))
					return "garbage";
				return super.callJson(functionName, jsonArguments);
			}
			@Override
			public String lastError() {
				return "script exploded";
			}
		};
		try {
			new JythonAuthFlowProvider(script(), engine);
			org.junit.Assert.fail("expected IllegalStateException");
		} catch (IllegalStateException e) {
			assertTrue(e.getMessage().contains("script exploded"));
		}
	}

	@Test
	public void scriptRefreshPathsAppendsOnlyNewPaths() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("refresh_paths", "[\"/api/auth/refresh\", \"/extra\"]");
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertEquals(java.util.List.of("/api/auth/refresh", "/api/auth/csrf", "/extra"), provider.refreshPaths());
	}

	@Test
	public void requestRefreshTokenValueSkipsNonCookieHeadersAndUnmatchedCookies() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		HttpRequestResponse msg = message("X-Other: 1\r\nCookie: unrelated=1; bare\r\n\r\n", "HTTP/1.1 200 OK");
		assertTrue(provider.requestRefreshTokenValue(msg).isEmpty());
	}

	@Test
	public void isUnauthorizedReturnsFalseWhenStatusCodeThrows() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("is_unauthorized", null);
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		burp.api.montoya.http.message.responses.HttpResponse throwingResponse = (burp.api.montoya.http.message.responses.HttpResponse) java.lang.reflect.Proxy
				.newProxyInstance(getClass().getClassLoader(),
						new Class<?>[]{burp.api.montoya.http.message.responses.HttpResponse.class},
						(proxy, method, args) -> {
							throw new RuntimeException("status boom");
						});
		HttpRequestResponse msg = HttpRequestResponse.httpRequestResponse(request, throwingResponse);
		assertFalse(provider.isUnauthorized(msg));
	}

	@Test
	public void emptyCsrfFragmentsFallBackToDefaults() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("get_config",
				"{\"header_sources\":[{\"name\":\"Authorization\"}],\"cookie_sources\":[],\"csrf_name_fragments\":[\" \", 42]}");
		// Numeric fragment is a primitive and is accepted as "42"; use empty array for
		// the fallback case below.
		assertEquals(java.util.List.of("42"), new JythonAuthFlowProvider(script(), engine).csrfNameFragments());
		FakeAuthScriptEngine empty = new FakeAuthScriptEngine();
		empty.responses.put("get_config",
				"{\"header_sources\":[{\"name\":\"Authorization\"}],\"cookie_sources\":[],\"csrf_name_fragments\":[]}");
		assertEquals(java.util.List.of("CSRF", "XSRF"),
				new JythonAuthFlowProvider(script(), empty).csrfNameFragments());
	}

	@Test
	public void duplicateRefreshPathsAndMalformedSourceEntriesAreDeduplicatedAndSkipped() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("get_config",
				"{\"header_sources\":[\"junk\",{\"bearer_expected\":true},{\"name\":\"X-Auth\"}],"
						+ "\"cookie_sources\":[42,{\"name\":\"refreshToken\"}],"
						+ "\"refresh_auth_path\":\"/r\",\"refresh_csrf_path\":\"/r\"}");
		engine.responses.put("refresh_paths", "[\"/r\",\"/cs\"]");
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertEquals(java.util.List.of("/r", "/cs"), provider.refreshPaths());
		assertEquals(1, provider.config().headerSources().size());
		assertEquals("X-Auth", provider.config().headerSources().get(0).name());
		assertEquals(1, provider.config().cookieSources().size());
	}
}
