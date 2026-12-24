package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.auth.AuthFlowProvider;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.AuthMaterialConfig;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.entity.StatusPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class RequestControllerTest extends AbstractTest {

	private CurrentConfig config;
	private StubMontoyaApi api;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setTableModel(new RequestTableModel());
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.setTableModel(null);
	}

	private static Session makeSession(String name) {
		return new Session(name, "Authorization: Bearer X", false, "", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), new StatusPanel());
	}

	private static HttpRequestResponse messageWith(String token) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token + "\r\n\r\n");
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nOK");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static List<AnalyzerRequestResponse> resultsFor(Session session) {
		return new ArrayList<>(session.getRequestResponseMap().values());
	}

	private static String jwt(String payloadJson) {
		String header = Base64.getUrlEncoder().withoutPadding()
				.encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8));
		String payload = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
		return header + "." + payload + "."
				+ Base64.getUrlEncoder().withoutPadding().encodeToString("sig".getBytes(StandardCharsets.UTF_8));
	}

	private static void registerSession(String username) {
		SessionRegistry.getInstance().processMessage(messageWith(jwt("{\"username\":\"" + username + "\"}")));
	}

	private static HttpRequestResponse messageWithPath(String path) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET " + path + " HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer token\r\n\r\n");
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nOK");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static void installRefreshPathsProvider() {
		SessionRegistry.getInstance().setProvider(new AuthFlowProvider() {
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
				return List.of("/api/auth/refresh", "/api/auth/csrf");
			}
		});
	}

	@Test
	public void analyzeDoesNotThrowWhenTableModelIsNull() {
		config.setTableModel(null);
		new RequestController().analyze(messageWith("token"));
	}

	@Test
	public void disabledSessionMakesNoRequest() {
		Session session = makeSession("bob");
		session.setDisabled(true);
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		// the stub response was never consumed: no request was sent
		assertEquals(1, api.sendRequestResponses.size());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertEquals(BypassConstants.NA, results.get(0).status());
		assertEquals("Session disabled.", results.get(0).infoText());
	}

	@Test
	public void enabledSessionMakesRequest() {
		Session session = makeSession("carol");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		// the stub response was consumed: a request was sent
		assertTrue(api.sendRequestResponses.isEmpty());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertNotEquals("Session disabled.", results.get(0).infoText());
		assertEquals(BypassConstants.SAME, results.get(0).status());
	}

	@Test
	public void baselineSessionMakesNoRequest() {
		// alice is seen first, so she becomes the baseline by default
		registerSession("alice");
		Session session = makeSession("alice");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		// the stub response was never consumed: the baseline request was not replayed
		assertEquals(1, api.sendRequestResponses.size());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertEquals(BypassConstants.NA, results.get(0).status());
		assertEquals("Baseline session.", results.get(0).infoText());
	}

	@Test
	public void baselineSessionIsSkippedWhileOtherSessionsAreReplayed() {
		registerSession("alice");
		registerSession("bob");
		Session baseline = makeSession("alice");
		Session other = makeSession("bob");
		config.addSession(baseline);
		config.addSession(other);
		// only one stub response: enough for the non-baseline session alone
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		assertTrue(api.sendRequestResponses.isEmpty());

		List<AnalyzerRequestResponse> baselineResults = resultsFor(baseline);
		assertEquals(1, baselineResults.size());
		assertEquals(BypassConstants.NA, baselineResults.get(0).status());
		assertEquals("Baseline session.", baselineResults.get(0).infoText());

		List<AnalyzerRequestResponse> otherResults = resultsFor(other);
		assertEquals(1, otherResults.size());
		assertEquals(BypassConstants.SAME, otherResults.get(0).status());
	}

	@Test
	public void refreshAndCsrfRefreshEndpointsAreNotReplayed() {
		installRefreshPathsProvider();
		Session session = makeSession("dave");
		config.addSession(session);
		api.sendRequestResponses.add(messageWithPath("/api/auth/refresh"));
		api.sendRequestResponses.add(messageWithPath("/api/auth/csrf"));

		new RequestController().analyze(messageWithPath("/api/auth/refresh"));
		new RequestController().analyze(messageWithPath("/API/AUTH/CSRF?next=/home"));

		// the stub responses were never consumed: no request was sent
		assertEquals(2, api.sendRequestResponses.size());

		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(2, results.size());
		for (AnalyzerRequestResponse result : results) {
			assertEquals(BypassConstants.NA, result.status());
			assertEquals("Refresh endpoint.", result.infoText());
		}
	}

	@Test
	public void nonRefreshPathIsStillReplayedWhenRefreshPathsKnown() {
		installRefreshPathsProvider();
		Session session = makeSession("erin");
		config.addSession(session);
		api.sendRequestResponses.add(messageWithPath("/protected"));

		new RequestController().analyze(messageWithPath("/protected"));

		assertTrue(api.sendRequestResponses.isEmpty());
		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertEquals(BypassConstants.SAME, results.get(0).status());
	}
}
