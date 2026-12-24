package com.protect7.authanalyzer.controller;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.AutoExtractLocation;
import com.protect7.authanalyzer.entities.FromToExtractLocation;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.auth.AuthFlowProvider;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.AuthMaterialConfig;
import com.protect7.authanalyzer.auth.LocatedToken;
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

import java.lang.reflect.Field;
import java.net.URI;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

public class RequestControllerEdgeTest extends AbstractTest {

	private CurrentConfig config;
	private StubMontoyaApi api;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.setTableModel(new RequestTableModel());
		config.setRespectResponseCodeForSameStatus(true);
		config.setRespectResponseCodeForSimilarFlag(true);
		config.setDerivationForSimilarStatus(5);
	}

	@After
	public void tearDown() {
		config.clearSessionList();
		config.setTableModel(null);
	}

	private static Session session(String name, String headersToReplace) {
		return new Session(name, headersToReplace, false, "", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), new StatusPanel());
	}

	private static HttpRequestResponse message(String rawRequest, String rawResponse) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), rawRequest);
		HttpResponse response = rawResponse == null ? null : HttpResponse.httpResponse(rawResponse);
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static AnalyzerRequestResponse onlyResult(Session session) {
		List<AnalyzerRequestResponse> results = new ArrayList<>(session.getRequestResponseMap().values());
		assertEquals(1, results.size());
		return results.get(0);
	}

	@Test
	public void nullMessageAndNullRequestAreLoggedWithoutThrowing() {
		new RequestController().analyze(null);
		assertTrue(api.logError.stream().anyMatch(line -> line.contains("null values")));
		new RequestController().analyze(
				HttpRequestResponse.httpRequestResponse(null, HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n")));
		assertTrue(api.logError.size() >= 2);
	}

	@Test
	public void pausedSessionIsFiltered() throws Exception {
		Session session = session("paused", "Authorization: Bearer X");
		Field running = StatusPanel.class.getDeclaredField("running");
		running.setAccessible(true);
		running.setBoolean(session.getStatusPanel(), false);
		config.addSession(session);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals("Filtered due to paused session.", onlyResult(session).infoText());
		assertEquals(1, api.sendRequestResponses.size());
	}

	@Test
	public void sameHeaderSessionIsFiltered() {
		Session session = session("same", "Authorization: Bearer X");
		session.setFilterRequestsWithSameHeader(true);
		config.addSession(session);
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer X\r\n\r\n",
						"HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals("Filtered due to same header.", onlyResult(session).infoText());
	}

	@Test
	public void scopeRestrictionFiltersOutsideAndAllowsInside() {
		Session outside = session("outside", "Authorization: Bearer X");
		outside.setRestrictToScope(true);
		outside.setScopeUrl(URI.create("https://other.example/only"));
		config.addSession(outside);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals("Filtered due to scope restriction.", onlyResult(outside).infoText());
		assertEquals(1, api.sendRequestResponses.size());

		Session inside = session("inside", "Authorization: Bearer X");
		inside.setRestrictToScope(true);
		inside.setScopeUrl(URI.create("https://example.com/"));
		config.addSession(inside);
		config.clearSessionList();
		config.addSession(inside);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals(BypassConstants.SAME, onlyResult(inside).status());
	}

	@Test
	public void nullSessionResponseIsReportedAsNullResponse() {
		Session session = session("noresp", "Authorization: Bearer X");
		config.addSession(session);
		// No queued stub responses: StubMontoyaApi returns a response-less message
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertTrue(onlyResult(session).infoText().contains("Session Request / Response is null"));
		assertEquals(-1, onlyResult(session).statusCode());
	}

	@Test
	public void nullOriginalResponseIsRecordedAsDropped() {
		Session session = session("dropped", "Authorization: Bearer X");
		config.addSession(session);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController().analyze(message("GET /x?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n", null));
		assertEquals(BypassConstants.NA, onlyResult(session).status());
		assertEquals(1, config.getTableModel().getOriginalRequestResponseList().size());
		assertEquals("Request Dropped. No Response to show.",
				config.getTableModel().getOriginalRequestResponseList().get(0).getInfoText());
		assertEquals(-1, config.getTableModel().getOriginalRequestResponseList().get(0).getStatusCode());
	}

	@Test
	public void autoExtractAndFromToTokensAreExtractedFromSessionResponse() {
		Token cookieToken = new TokenBuilder().setName("session").setExtractName("session")
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE)).setIsAutoExtract(true)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).build();
		Token fromToToken = new TokenBuilder().setName("fromto").setGrepFromString("START-").setGrepToString("-END")
				.setIsFromToString(true).setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).build();
		Session session = session("extract", "Authorization: Bearer X");
		session.setTokens(List.of(cookieToken, fromToToken));
		config.addSession(session);
		api.sendRequestResponses.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; Path=/\r\n\r\nSTART-token42-END"));
		new RequestController().analyze(
				message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nSTART-token42-END"));
		assertEquals("abc123", cookieToken.getValue());
		assertEquals("token42", fromToToken.getValue());
		assertNotNull(cookieToken.getRequestResponse());
	}

	@Test
	public void analyzeResponseCoversSameSimilarAndDifferent() {
		RequestController controller = new RequestController();
		HttpResponse ok = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\nhello");
		assertEquals(BypassConstants.SAME, controller.analyzeResponse(ok, ok));
		// Same body but different status: SAME only when status code is not respected
		HttpResponse created = HttpResponse.httpResponse("HTTP/1.1 201 Created\r\n\r\nhello");
		assertEquals(BypassConstants.DIFFERENT, controller.analyzeResponse(ok, created));
		config.setRespectResponseCodeForSameStatus(false);
		assertEquals(BypassConstants.SAME, controller.analyzeResponse(ok, created));
		config.setRespectResponseCodeForSameStatus(true);
		// Similar: same status, body length within 5% (1 char in 20)
		HttpResponse twenty = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n0123456789abcdefghij");
		HttpResponse nineteen = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n0123456789abcdefghi");
		assertEquals(BypassConstants.SIMILAR, controller.analyzeResponse(twenty, nineteen));
		// Different: same status but length far apart
		assertEquals(BypassConstants.DIFFERENT, controller.analyzeResponse(twenty, ok));
		// Similar when similar-status code is not respected (different status, length
		// within range)
		HttpResponse created19 = HttpResponse.httpResponse("HTTP/1.1 201 Created\r\n\r\n0123456789abcdefghi");
		assertEquals(BypassConstants.DIFFERENT, controller.analyzeResponse(twenty, created19));
		config.setRespectResponseCodeForSimilarFlag(false);
		assertEquals(BypassConstants.SIMILAR, controller.analyzeResponse(twenty, created19));
		config.setRespectResponseCodeForSimilarFlag(true);
	}

	@Test
	public void isSameHeaderAndToHeaderLines() {
		Session session = session("hdr", "Authorization: Bearer X\nX-Custom: 1");
		assertTrue(new RequestController()
				.isSameHeader(List.of("GET /x HTTP/1.1", "Authorization: Bearer X", "X-Custom: 1"), session));
		assertTrue(!new RequestController().isSameHeader(List.of("Authorization: Bearer X"), session));
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /x?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertEquals("GET /x?q=1 HTTP/1.1", RequestController.toHeaderLines(request).get(0));
	}

	@Test
	public void unauthorizedReplayIsRefreshedAndRetriedOnce() {
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.clear();
		// Alice is seen first so she is the baseline; carol is the replayed session.
		registry.updateMaterial(
				new AuthMaterial("alice", LocatedToken.header("Authorization", "alice", true), null, null, null, null));
		AuthMaterial oldCarol = new AuthMaterial("carol", LocatedToken.header("Authorization", "old", true), null, null,
				null, null);
		registry.updateMaterial(oldCarol);
		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "refreshing";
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
				return Optional.of(oldCarol);
			}

			@Override
			public boolean supportsRefresh() {
				return true;
			}

			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.of(new AuthMaterial("carol", LocatedToken.header("Authorization", "new", true), null,
						null, null, null));
			}

			@Override
			public List<String> refreshPaths() {
				return List.of("/refresh");
			}
		});
		Session session = session("carol", "Authorization: Bearer stale");
		config.addSession(session);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 401 Unauthorized\r\n\r\n"));
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertTrue(api.sendRequestResponses.isEmpty());
		assertEquals(BypassConstants.SAME, onlyResult(session).status());
		assertEquals("new", registry.get("carol").orElseThrow().getAuthToken());
	}

	@Test
	public void analyzeResponseCoversNegativeLengthDifferenceAndEmptyBodies() {
		RequestController controller = new RequestController();
		// Negative difference within the 5% range (range is 10 for a 200-char body)
		HttpResponse longBody = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n" + "a".repeat(200));
		assertEquals(BypassConstants.SIMILAR, controller
				.analyzeResponse(HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n" + "a".repeat(199)), longBody));
		HttpResponse empty = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		assertEquals(BypassConstants.SAME, controller.analyzeResponse(empty, empty));
		assertEquals(BypassConstants.DIFFERENT,
				controller.analyzeResponse(HttpResponse.httpResponse("HTTP/1.1 201 Created\r\n\r\n"),
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\nx")));
	}

	@Test
	public void analyzeResponseSimilarRangeIsPercentNotDivisor() {
		RequestController controller = new RequestController();
		config.setDerivationForSimilarStatus(51);
		try {
			HttpResponse original = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n" + "a".repeat(1000));
			// 52% shorter: outside a 51% range (510), though the old 100/51 divisor
			// computed a 100% range and wrongly reported SIMILAR.
			assertEquals(BypassConstants.DIFFERENT, controller.analyzeResponse(original,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n" + "b".repeat(480))));
			// 50% shorter: inside the 51% range.
			assertEquals(BypassConstants.SIMILAR, controller.analyzeResponse(original,
					HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n" + "b".repeat(500))));
		} finally {
			config.setDerivationForSimilarStatus(5);
		}
	}

	@Test
	public void scopeMatchesExactPathEmptyPathAndScheme() {
		Session exact = session("exact", "Authorization: Bearer X");
		exact.setRestrictToScope(true);
		exact.setScopeUrl(URI.create("https://example.com/only"));
		config.addSession(exact);
		api.sendRequestResponses
				.add(message("GET /only HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /only HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals(BypassConstants.SAME, onlyResult(exact).status());

		Session insecure = session("insecure", "Authorization: Bearer X");
		insecure.setRestrictToScope(true);
		insecure.setScopeUrl(URI.create("http://example.com/"));
		config.clearSessionList();
		config.addSession(insecure);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals("Filtered due to scope restriction.", onlyResult(insecure).infoText());

		Session noPath = session("nopath", "Authorization: Bearer X");
		noPath.setRestrictToScope(true);
		noPath.setScopeUrl(URI.create("https://example.com"));
		config.clearSessionList();
		config.addSession(noPath);
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals(BypassConstants.SAME, onlyResult(noPath).status());
	}

	@Test
	public void scopeRestrictionRespectsPort() {
		Session scoped = session("scoped", "Authorization: Bearer X");
		scoped.setRestrictToScope(true);
		scoped.setScopeUrl(URI.create("https://example.com:8443/"));
		config.addSession(scoped);
		// Original request arrives on the default https port, not the scoped port.
		api.sendRequestResponses
				.add(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nOK"));
		assertEquals("Filtered due to scope restriction.", onlyResult(scoped).infoText());

		// The same request on the scoped port is inside the scope.
		config.clearSessionList();
		config.addSession(scoped);
		scoped.clearRequestResponseMap();
		HttpRequest portRequest = HttpRequest.httpRequest(HttpService.httpService("example.com", 8443, true),
				"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		HttpRequestResponse portMessage = HttpRequestResponse.httpRequestResponse(portRequest,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\nOK"));
		api.sendRequestResponses.add(portMessage);
		new RequestController().analyze(portMessage);
		assertEquals(BypassConstants.SAME, onlyResult(scoped).status());
	}

	@Test
	public void higherPriorityTokenKeepsItsRequestResponseOnExtraction() {
		Token fromToToken = new TokenBuilder().setName("fromto").setGrepFromString("START-").setGrepToString("-END")
				.setIsFromToString(true).setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).build();
		HttpRequestResponse preset = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\nSTART-preset-END");
		fromToToken.setRequestResponse(preset);
		fromToToken.setPriority(5);
		Session session = session("priority", "Authorization: Bearer X");
		session.setTokens(List.of(fromToToken));
		config.addSession(session);
		api.sendRequestResponses.add(
				message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nSTART-token42-END"));
		new RequestController().analyze(
				message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nSTART-token42-END"));
		assertEquals("token42", fromToToken.getValue());
		assertEquals(preset, fromToToken.getRequestResponse());
		assertEquals(5, fromToToken.getPriority());
	}

	@Test
	public void autoExtractSuccessIsNotOverwrittenByFailingFromToExtraction() {
		Token dualToken = new TokenBuilder().setName("dual").setExtractName("session").setIsAutoExtract(true)
				.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE)).setIsFromToString(true)
				.setGrepFromString("START-").setGrepToString("-END")
				.setFromToExtractLocationSet(EnumSet.of(FromToExtractLocation.BODY))
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).build();
		Session session = session("dual", "Authorization: Bearer X");
		session.setTokens(List.of(dualToken));
		config.addSession(session);
		HttpRequestResponse queued = message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
				"HTTP/1.1 200 OK\r\nSet-Cookie: session=cookie-value; Path=/\r\n\r\nno markers here");
		api.sendRequestResponses.add(queued);
		new RequestController()
				.analyze(message("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\noriginal"));
		assertEquals("cookie-value", dualToken.getValue());
		// The auto-extract success must still record the response for renewal,
		// even though the From-To attempt on the same token found nothing.
		assertEquals(queued, dualToken.getRequestResponse());
	}
}
