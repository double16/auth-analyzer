package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.List;
import java.util.Optional;

public class SessionKeeperActionTest extends AbstractTest {

	private static final AuthMaterial OLD = new AuthMaterial("alice",
			LocatedToken.header("Authorization", "new-auth", true), LocatedToken.cookie("refreshToken", "new-refresh"),
			LocatedToken.header("X-CSRF-Token", "new-csrf", false), null, null);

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
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh");
		}
	}

	private static class TestActionData implements SessionHandlingActionData {
		private final HttpRequest request;

		TestActionData(HttpRequest request) {
			this.request = request;
		}

		@Override
		public HttpRequest request() {
			return request;
		}

		@Override
		public List<HttpRequestResponse> macroRequestResponses() {
			return List.of();
		}

		@Override
		public Annotations annotations() {
			return null;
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
	public void nameIsStable() {
		assertEquals("Auth Analyzer: keep session valid", new SessionKeeperAction().name());
	}

	@Test
	public void rewritesResolvableRequest() {
		ActionResult result = new SessionKeeperAction(registryWith(new StubProvider()))
				.performAction(new TestActionData(
						request("GET /protected HTTP/1.1", "Authorization: Bearer stale\r\nX-CSRF-Token: stale")));
		assertEquals("Bearer new-auth", result.request().headerValue("Authorization"));
		assertEquals("new-csrf", result.request().headerValue("X-CSRF-Token"));
	}

	@Test
	public void passesThroughRefreshEndpointAndUnresolvableRequest() {
		SessionKeeperAction action = new SessionKeeperAction(registryWith(new StubProvider()));
		HttpRequest refresh = request("POST /api/auth/refresh HTTP/1.1", "Authorization: Bearer stale");
		assertSame(refresh, action.performAction(new TestActionData(refresh)).request());

		StubProvider emptyProvider = new StubProvider();
		emptyProvider.extractReturnsMaterial = false;
		SessionKeeperAction emptyAction = new SessionKeeperAction(registryWith(emptyProvider));
		HttpRequest original = request("GET /protected HTTP/1.1", "Authorization: Bearer stale");
		assertSame(original, emptyAction.performAction(new TestActionData(original)).request());
	}
}
