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

public class JythonAuthFlowProviderTest extends AbstractTest {

	private static HttpRequestResponse message() {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n"));
	}

	private static HttpRequestResponse messageWithStatus(String statusLine) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer old-auth\r\nCookie: refreshToken=old-refresh\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(statusLine + "\r\n\r\n"));
	}

	private static Path script() throws Exception {
		Path file = Files.createTempFile("flow", ".py");
		Files.writeString(file, "# fake\n");
		return file;
	}

	@Test
	public void extractsAndRefreshesFromScript() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		assertEquals("Fake", provider.name());
		assertTrue(provider.supportsRefresh());
		assertTrue(provider.isUnauthorized(message()));
		var session = provider.extractSession(message());
		assertTrue(session.isPresent());
		assertEquals("alice", session.get().getUsername());
		assertEquals("old-auth", session.get().getAuthToken());
		var refreshed = provider.refreshAuthToken(message(), session.get());
		assertTrue(refreshed.isPresent());
		assertEquals("new-auth", refreshed.get().getAuthToken());
		assertEquals("new-refresh", refreshed.get().getRefreshToken().orElse(null));
		var csrf = provider.refreshCsrfToken(message(), session.get());
		assertTrue(csrf.isPresent());
		assertEquals("new-csrf", csrf.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("new-csrf-cookie", csrf.get().getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertTrue(provider.refreshPaths().contains("/api/auth/refresh"));
		assertEquals("old-refresh", provider.requestRefreshTokenValue(message()).orElse(null));
		assertTrue(provider.extractResponseUpdate(message()).isEmpty());
	}

	@Test
	public void refreshPassesOnlyRequestResponseAndCurrentMaterial() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		var session = provider.extractSession(message());
		assertTrue(session.isPresent());
		assertTrue(provider.refreshAuthToken(message(), session.get()).isPresent());
		assertEquals(3, engine.lastArguments.get("refresh_auth_token").length);
		assertTrue(provider.refreshCsrfToken(message(), session.get()).isPresent());
		assertEquals(3, engine.lastArguments.get("refresh_csrf_token").length);
		assertFalse(engine.lastArguments.containsKey("login_credentials"));
	}

	@Test
	public void rejectsMissingFileAndUnavailableEngine() throws Exception {
		assertThrows(IllegalArgumentException.class,
				() -> new JythonAuthFlowProvider(Path.of("/no/such/flow.py"), new FakeAuthScriptEngine()));
		FakeAuthScriptEngine unavailable = new FakeAuthScriptEngine();
		unavailable.available = false;
		assertThrows(IllegalStateException.class, () -> new JythonAuthFlowProvider(script(), unavailable));
	}

	@Test
	public void scriptErrorYieldsEmptyResults() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("extract_session", "not-json");
		engine.responses.put("refresh_auth_token", null);
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertFalse(provider.extractSession(message()).isPresent());
		assertFalse(provider.refreshAuthToken(message(), null).isPresent());
		assertFalse(provider.isUnauthorized(null));
	}

	@Test
	public void isUnauthorizedPassesFullRequestAndResponseToScript() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertTrue(provider.isUnauthorized(message()));
		String[] arguments = engine.lastArguments.get("is_unauthorized");
		assertEquals(2, arguments.length);
		assertTrue(arguments[0].contains("GET /protected") || arguments[0].contains("Authorization"));
		assertTrue(arguments[1].contains("401"));
	}

	@Test
	public void isUnauthorizedScriptResultIsAuthoritative() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("is_unauthorized", "false");
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertFalse(provider.isUnauthorized(message()));
		engine.responses.put("is_unauthorized", "true");
		assertTrue(provider.isUnauthorized(messageWithStatus("HTTP/1.1 200 OK")));
	}

	@Test
	public void isUnauthorizedFallsBackToStatusWhenScriptReturnsNothing() throws Exception {
		FakeAuthScriptEngine engine = new FakeAuthScriptEngine();
		engine.responses.put("is_unauthorized", null);
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), engine);
		assertTrue(provider.isUnauthorized(messageWithStatus("HTTP/1.1 401 Unauthorized")));
		assertTrue(provider.isUnauthorized(messageWithStatus("HTTP/1.1 403 Forbidden")));
		assertFalse(provider.isUnauthorized(messageWithStatus("HTTP/1.1 200 OK")));
	}

	@Test
	public void refreshClearsSendContextAfterwards() throws Exception {
		JythonAuthFlowProvider provider = new JythonAuthFlowProvider(script(), new FakeAuthScriptEngine());
		var session = provider.extractSession(message());
		assertTrue(provider.refreshAuthToken(message(), session.get()).isPresent());
		assertFalse(RefreshSendContext.current().isPresent());
		assertTrue(provider.refreshCsrfToken(message(), session.get()).isPresent());
		assertFalse(RefreshSendContext.current().isPresent());
	}
}
