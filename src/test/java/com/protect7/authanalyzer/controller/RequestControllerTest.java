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
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.entity.StatusPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.Setting;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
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

	private static class ProactiveProvider implements AuthFlowProvider {
		final AtomicInteger refreshCalls = new AtomicInteger();
		final AuthMaterial refreshed;

		ProactiveProvider(AuthMaterial refreshed) {
			this.refreshed = refreshed;
		}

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
		public boolean supportsRefresh() {
			return true;
		}

		@Override
		public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
			refreshCalls.incrementAndGet();
			return Optional.of(refreshed);
		}

		@Override
		public List<String> refreshPaths() {
			return List.of("/api/auth/refresh");
		}
	}

	private ProactiveProvider installProactiveProvider(String username, boolean enabled) {
		long now = Instant.now().getEpochSecond();
		if (!"alice".equals(username)) {
			// Seed alice first so the test user is not the default baseline.
			SessionRegistry.getInstance().updateMaterial(new AuthMaterial("alice",
					LocatedToken.header("Authorization", "alice-auth", true), null, null, null, null));
		}
		String expiring = jwt("{\"username\":\"" + username + "\",\"exp\":" + (now + 30) + "}");
		String fresh = jwt("{\"username\":\"" + username + "\",\"exp\":" + (now + 3600) + "}");
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest template = HttpRequest.httpRequest(service,
				"POST /api/auth/refresh HTTP/1.1\r\nHost: example.com\r\nCookie: refreshToken=old-refresh\r\n\r\n");
		SessionRegistry.getInstance()
				.updateMaterial(new AuthMaterial(username, LocatedToken.header("Authorization", expiring, true),
						LocatedToken.cookie("refreshToken", "old-refresh"), null, null, null, "/api/auth/refresh",
						template, null, null));
		ProactiveProvider provider = new ProactiveProvider(new AuthMaterial(username,
				LocatedToken.header("Authorization", fresh, true), LocatedToken.cookie("refreshToken", "old-refresh"),
				null, null, null, "/api/auth/refresh", template, null, null));
		SessionRegistry.getInstance().setProvider(provider);
		api.preferencesMap.put(Setting.Item.PROACTIVE_JWT_REFRESH.toString(), Boolean.toString(enabled));
		return provider;
	}

	@Test
	public void replayRefreshesExpiringJwtForRegistryBackedSession() {
		ProactiveProvider provider = installProactiveProvider("bob", true);
		Session session = makeSession("bob");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		assertEquals(1, provider.refreshCalls.get());
		assertTrue(api.sendRequestResponses.isEmpty());
	}

	@Test
	public void replayDoesNotRefreshWhenSettingDisabled() {
		ProactiveProvider provider = installProactiveProvider("bob", false);
		Session session = makeSession("bob");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		assertEquals(0, provider.refreshCalls.get());
	}

	@Test
	public void baselineSessionIsNotProactivelyRefreshed() {
		ProactiveProvider provider = installProactiveProvider("alice", true);
		// alice is the first registry entry, so she is the baseline by default
		assertTrue(SessionRegistry.getInstance().isBaseline("alice"));
		Session session = makeSession("alice");
		config.addSession(session);
		api.sendRequestResponses.add(messageWith("token"));

		new RequestController().analyze(messageWith("token"));

		assertEquals(0, provider.refreshCalls.get());
		assertEquals(1, api.sendRequestResponses.size());
	}

	@Test
	public void replayRefreshesAndRetriesOn401ForRegistryBackedSession() {
		registerSession("alice");
		SessionRegistry.getInstance()
				.updateMaterial(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-old", true),
						LocatedToken.cookie("refreshToken", "bob-refresh"), null, null, null));
		final AtomicInteger refreshCalls = new AtomicInteger();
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
			public Optional<String> requestRefreshTokenValue(HttpRequestResponse message) {
				return Optional.empty();
			}

			@Override
			public boolean supportsRefresh() {
				return true;
			}

			@Override
			public boolean isUnauthorized(HttpRequestResponse message) {
				return message.response() != null && message.response().statusCode() == 401;
			}

			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				refreshCalls.incrementAndGet();
				return Optional.of(new AuthMaterial("bob", LocatedToken.header("Authorization", "bob-new", true),
						LocatedToken.cookie("refreshToken", "bob-refresh"), null, null, null));
			}

			@Override
			public Optional<AuthMaterial> refreshCsrfToken(HttpRequestResponse failed, AuthMaterial current) {
				return Optional.empty();
			}

			@Override
			public List<String> refreshPaths() {
				return List.of("/api/auth/refresh");
			}
		});
		Session session = makeSession("bob");
		config.addSession(session);
		HttpService service = HttpService.httpService("example.com", 443, true);
		api.sendRequestResponses.add(HttpRequestResponse.httpRequestResponse(
				HttpRequest.httpRequest(service, "GET /protected HTTP/1.1\r\nHost: example.com\r\n\r\n"),
				HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n")));
		api.sendRequestResponses.add(HttpRequestResponse.httpRequestResponse(
				HttpRequest.httpRequest(service, "GET /protected HTTP/1.1\r\nHost: example.com\r\n\r\n"),
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nOK")));

		new RequestController().analyze(messageWith("token"));

		assertEquals(1, refreshCalls.get());
		assertTrue(api.sendRequestResponses.isEmpty());
		List<AnalyzerRequestResponse> results = resultsFor(session);
		assertEquals(1, results.size());
		assertEquals(200, results.get(0).statusCode());
	}

	@Test
	public void unauthAndInvalidReplaysOn401AreNotRefreshedOrRecorded() {
		registerSession("alice");
		final AtomicInteger refreshCalls = new AtomicInteger();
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
			public boolean supportsRefresh() {
				return true;
			}

			@Override
			public boolean isUnauthorized(HttpRequestResponse message) {
				return message.response() != null && message.response().statusCode() == 401;
			}

			@Override
			public Optional<AuthMaterial> refreshAuthToken(HttpRequestResponse failed, AuthMaterial current) {
				refreshCalls.incrementAndGet();
				return Optional.empty();
			}

			@Override
			public List<String> refreshPaths() {
				return List.of("/api/auth/refresh");
			}
		});
		HttpService service = HttpService.httpService("example.com", 443, true);
		for (String name : List.of("unauth", "invalid")) {
			config.clearSessionList();
			Session session = makeSession(name);
			config.addSession(session);
			api.sendRequestResponses.add(HttpRequestResponse.httpRequestResponse(
					HttpRequest.httpRequest(service, "GET /protected HTTP/1.1\r\nHost: example.com\r\n\r\n"),
					HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\n\r\n")));
			new RequestController().analyze(messageWith("token"));
			List<AnalyzerRequestResponse> results = resultsFor(session);
			assertEquals(1, results.size());
			assertEquals(401, results.get(0).statusCode());
		}
		assertEquals(0, refreshCalls.get());
		assertTrue(SessionRegistry.getInstance().getHistory().snapshot().stream().noneMatch(
				record -> record.kind() == com.protect7.authanalyzer.auth.ExchangeRecord.Kind.REFRESH_FAILED));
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
