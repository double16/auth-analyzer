package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class SessionRegistryTest extends AbstractTest {

	private SessionRegistry registry;

	@Before
	public void setUp() {
		registry = new SessionRegistry();
	}

	@After
	public void tearDown() {
		registry.clear();
	}

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static HttpRequestResponse buildMessage(String token, String csrfHeaderValue) {
		return buildMessage(token, csrfHeaderValue, "/protected");
	}

	private static HttpRequestResponse buildMessage(String token, String csrfHeaderValue, String path) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		String requestHeaders = "GET " + path + " HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer " + token
				+ "\r\n";
		if (csrfHeaderValue != null) {
			requestHeaders += "X-CSRF-Token: " + csrfHeaderValue + "\r\n";
		}
		requestHeaders += "\r\n";
		HttpRequest request = HttpRequest.httpRequest(service, requestHeaders);
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static HttpRequestResponse buildMessageWithResponse(String requestLine, String rawRequestHeaders,
			String rawResponse) {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				requestLine + "\r\nHost: example.com\r\n" + rawRequestHeaders + "\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(rawResponse));
	}

	private static HttpRequestResponse buildMessageWithRefreshCookie(String token, String refreshCookie, String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nCookie: refreshToken=" + refreshCookie,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
	}

	private void fireListener(AtomicInteger count) {
		// count incremented by the listener below
	}

	@Test
	public void processMessageStoresSessionAndNotifiesListener() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1"));

		assertEquals(1, notifications.get());
		assertEquals(1, registry.size());
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("alice", material.getUsername());
		assertEquals(token, material.getAuthToken());
		assertEquals("csrf-1", material.getCsrfToken().orElse(null));
		assertTrue(material.getLastSeenAt() != null);
	}

	@Test
	public void processMessageWithUnchangedMaterialDoesNotNotify() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1"));
		registry.processMessage(buildMessage(token, "csrf-1"));

		assertEquals(1, notifications.get());
		assertEquals(1, registry.size());
	}

	@Test
	public void tokenChangeNotifiesListener() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1"));
		registry.processMessage(buildMessage(token2, "csrf-1"));

		assertEquals(2, notifications.get());
	}

	@Test
	public void processMessageWithUnusableMaterialIsIgnored() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		registry.processMessage(buildMessage("not-a-jwt", null));
		assertFalse(registry.get("alice").isPresent());
		assertEquals(0, notifications.get());
	}

	@Test
	public void replaceAllClearsThenPopulates() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		assertEquals(1, registry.size());

		List<AuthMaterial> newMaterials = new ArrayList<>();
		newMaterials.add(new AuthMaterial("bob", "token-b", null, null, Instant.now()));
		newMaterials.add(new AuthMaterial("alice", "token-a", "csrf-a", null, Instant.now()));
		registry.replaceAll(newMaterials);

		assertEquals(2, registry.size());
		assertEquals("token-b", registry.get("bob").orElse(null).getAuthToken());
		assertEquals("csrf-a", registry.get("alice").orElse(null).getCsrfToken().orElse(null));
	}

	@Test
	public void clearRemovesEverything() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		assertEquals(1, registry.size());
		registry.clear();
		assertEquals(0, registry.size());
	}

	@Test
	public void removeDeletesOneSession() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		assertTrue(registry.remove("alice"));
		assertFalse(registry.remove("alice"));
		assertEquals(0, registry.size());
	}

	@Test
	public void getSessionsSortsByUsernameCaseInsensitive() {
		registry.replaceAll(new ArrayList<>(List.of(new AuthMaterial("charlie", "t", null, null, Instant.now()),
				new AuthMaterial("alice", "t", null, null, Instant.now()),
				new AuthMaterial("Bob", "t", null, null, Instant.now()))));
		List<String> names = new ArrayList<>();
		for (AuthMaterial m : registry.getSessions()) {
			names.add(m.getUsername());
		}
		assertEquals(List.of("alice", "Bob", "charlie"), names);
	}

	@Test
	public void replaceAllNotifiesListener() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);
		registry.replaceAll(List.of(new AuthMaterial("alice", "t", null, null, Instant.now())));
		assertEquals(1, notifications.get());
	}

	@Test
	public void listenerRemovalStopsNotifications() {
		AtomicInteger notifications = new AtomicInteger(0);
		SessionRegistry.Listener listener = notifications::incrementAndGet;
		registry.addListener(listener);
		registry.removeListener(listener);
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		assertEquals(0, notifications.get());
	}

	@Test
	public void newSessionCapturesTokenAndCsrfRefreshPaths() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/login", material.getTokenRefreshPath().orElse(null));
		assertEquals("/login", material.getCsrfRefreshPath().orElse(null));
		assertTrue(material.getTokenRefreshRequest().isPresent());
		assertTrue(material.getCsrfRefreshRequest().isPresent());
	}

	@Test
	public void tokenChangeCapturesNewTokenRefreshPath() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1", "/login"));
		registry.processMessage(buildMessage(token2, "csrf-1", "/refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/refresh", material.getTokenRefreshPath().orElse(null));
		assertEquals(token2, material.getAuthToken());
	}

	@Test
	public void csrfChangeCapturesNewCsrfRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessage(token, "csrf-2", "/csrf-refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
		assertEquals("csrf-2", material.getCsrfToken().orElse(null));
	}

	@Test
	public void unchangedMaterialKeepsPreviousRefreshCaptures() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		// same token and CSRF at a different path: no refresh, no new capture
		registry.processMessage(buildMessage(token, "csrf-1", "/other"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/login", material.getTokenRefreshPath().orElse(null));
		assertEquals("/login", material.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void csrfDisappearanceClearsCsrfRefreshCapture() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessage(token, null, "/no-csrf"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertFalse(material.getCsrfToken().isPresent());
		assertFalse(material.getCsrfRefreshPath().isPresent());
		assertFalse(material.getCsrfRefreshRequest().isPresent());
	}

	@Test
	public void processMessageNullIsIgnored() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		registry.processMessage(null);

		assertEquals(0, notifications.get());
		assertEquals(0, registry.size());
	}

	@Test
	public void replaceAllNullIsIgnored() {
		registry.addListener(() -> {
		});
		registry.clear();

		registry.replaceAll(null);

		assertEquals(0, registry.size());
	}

	@Test
	public void removeWithNullAndUnknownIsIgnored() {
		assertFalse(registry.remove(null));
		assertFalse(registry.remove("nobody"));
	}

	@Test
	public void addListenerNullIsIgnored() {
		registry.addListener(null);
		registry.removeListener(null);
	}

	@Test
	public void staleMaterialNotifiesAfterMuchOlderInterval() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		registry.replaceAll(List.of(new AuthMaterial("alice", "token-a", null, null, Instant.now().minusSeconds(60))));
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));

		// one notification from replaceAll plus one from the much-older unchanged
		// material
		assertEquals(2, notifications.get());
	}

	@Test
	public void replaceAllSkipsNullMaterials() {
		List<AuthMaterial> materials = new ArrayList<>();
		materials.add(null);
		materials.add(new AuthMaterial("alice", "token-a", null, null, Instant.now()));
		registry.replaceAll(materials);

		assertEquals(1, registry.size());
		assertTrue(registry.get("alice").isPresent());
	}

	@Test
	public void setProviderRejectsNull() {
		assertThrows(IllegalArgumentException.class, () -> registry.setProvider(null));
	}

	@Test
	public void setProviderNotifiesListeners() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		AuthFlowProvider oldProvider = registry.getProvider();

		registry.setProvider(new JwtAuthFlowProvider("sub"));

		assertEquals(1, notifications.get());
		assertNotSame(oldProvider, registry.getProvider());
	}

	@Test
	public void setProviderWithSameInstanceDoesNotNotify() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		AuthFlowProvider provider = new JwtAuthFlowProvider();
		registry.setProvider(provider);
		registry.setProvider(provider);

		assertEquals(1, notifications.get());
	}

	@Test
	public void firstSessionBecomesBaselineByDefault() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));

		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void baselineDoesNotChangeWhenLaterSessionsArrive() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));

		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void setBaselineUsernameSwitchesBaselineAndNotifies() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		int before = notifications.get();

		assertTrue(registry.setBaselineUsername("bob"));

		assertEquals("bob", registry.getBaselineUsername().orElse(null));
		assertEquals(before + 1, notifications.get());
	}

	@Test
	public void setBaselineUsernameWithSameUsernameDoesNotNotify() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		assertFalse(registry.setBaselineUsername("alice"));
		assertEquals(0, notifications.get());
	}

	@Test
	public void setBaselineUsernameRejectsUnknownAndBlankUsers() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));

		assertFalse(registry.setBaselineUsername("unknown"));
		assertFalse(registry.setBaselineUsername(""));
		assertFalse(registry.setBaselineUsername(null));
		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void removingBaselineSessionFallsBackToFirstRemainingSession() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));

		assertTrue(registry.remove("alice"));

		assertEquals("bob", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void clearResetsBaselineAndFirstNewSessionBecomesBaseline() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.clear();

		assertFalse(registry.getBaselineUsername().isPresent());

		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));

		assertEquals("bob", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void isBaselineIdentifiesOnlyTheBaselineSession() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));

		assertTrue(registry.isBaseline("alice"));
		assertFalse(registry.isBaseline("bob"));
		assertFalse(registry.isBaseline("unknown"));
		assertFalse(registry.isBaseline(null));
		assertFalse(registry.isBaseline(""));

		assertTrue(registry.setBaselineUsername("bob"));

		assertFalse(registry.isBaseline("alice"));
		assertTrue(registry.isBaseline("bob"));
	}

	@Test
	public void isBaselineIsFalseWhenNoBaselineIsSet() {
		assertFalse(registry.isBaseline("alice"));
		assertFalse(registry.isBaseline(null));
	}

	@Test
	public void replaceAllDefaultsBaselineToFirstMaterial() {
		registry.replaceAll(List.of(new AuthMaterial("alice", "token-a", null, null, Instant.now()),
				new AuthMaterial("bob", "token-b", null, null, Instant.now())));

		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void setEnabledDisablesSessionAndNotifies() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		int before = notifications.get();

		assertTrue(registry.setEnabled("bob", false));

		assertTrue(registry.isDisabled("bob"));
		assertFalse(registry.isDisabled("alice"));
		assertEquals(before + 1, notifications.get());
	}

	@Test
	public void setEnabledRoundTripsAndIsIdempotent() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));

		assertTrue(registry.setEnabled("bob", false));
		assertFalse(registry.setEnabled("bob", false));
		assertTrue(registry.setEnabled("bob", true));
		assertFalse(registry.setEnabled("bob", true));
		assertFalse(registry.isDisabled("bob"));
	}

	@Test
	public void setEnabledRejectsBaselineDisable() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));

		assertFalse(registry.setEnabled("alice", false));
		assertFalse(registry.isDisabled("alice"));
	}

	@Test
	public void setEnabledRejectsUnknownAndBlankUsers() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));

		assertFalse(registry.setEnabled("unknown", false));
		assertFalse(registry.setEnabled("", false));
		assertFalse(registry.setEnabled(null, false));
		assertFalse(registry.isDisabled("unknown"));
	}

	@Test
	public void setBaselineUsernameRejectsDisabledSession() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.setEnabled("bob", false);

		assertFalse(registry.setBaselineUsername("bob"));
		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void removingSessionDropsItsDisabledState() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.setEnabled("bob", false);

		assertTrue(registry.remove("bob"));

		assertFalse(registry.isDisabled("bob"));
	}

	@Test
	public void replaceAllClearsDisabledState() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.setEnabled("bob", false);

		registry.replaceAll(List.of(new AuthMaterial("alice", "token-a", null, null, Instant.now()),
				new AuthMaterial("bob", "token-b", null, null, Instant.now())));

		assertFalse(registry.isDisabled("bob"));
	}

	@Test
	public void baselineFallsBackToFirstEnabledSession() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"carol\"}"), null));
		registry.setBaselineUsername("carol");
		// bob is not the baseline, so he can be disabled
		registry.setEnabled("bob", false);

		// carol was the baseline; removing her must fall back to the first
		// enabled session (bob is disabled and must never be chosen)
		registry.remove("carol");

		assertEquals("alice", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void clearResetsDisabledState() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.setEnabled("bob", false);
		assertTrue(registry.isDisabled("bob"));

		registry.clear();

		assertFalse(registry.isDisabled("bob"));
	}

	@Test
	public void setBaselineUsernameSurvivesReplaceAll() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), null));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null));
		registry.setBaselineUsername("bob");

		registry.replaceAll(List.of(new AuthMaterial("alice", "token-a", null, null, Instant.now()),
				new AuthMaterial("bob", "token-b", null, null, Instant.now())));

		assertEquals("bob", registry.getBaselineUsername().orElse(null));
	}

	@Test
	public void csrfOnlyResponseIsStashedAndAppliedByRefreshToken() {
		String refresh = jwt("{\"id\":\"r1\"}");
		registry.processMessage(buildMessageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + refresh,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=csrf-stashed; Path=/\r\n\r\n{\"csrfToken\":\"csrf-stashed\"}"));
		assertEquals(0, registry.size());

		registry.processMessage(buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), refresh, "/protected"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-stashed", material.getCsrfToken().orElse(null));
		assertEquals("/csrf", material.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void stashedCsrfIsNotAppliedForDifferentRefreshToken() {
		registry.processMessage(
				buildMessageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
						"HTTP/1.1 200 OK\r\nSet-Cookie: csrfToken=csrf-stashed; Path=/\r\n\r\n{}"));
		registry.processMessage(
				buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), jwt("{\"id\":\"r2\"}"), "/protected"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertFalse(material.getCsrfToken().isPresent());
	}

	@Test
	public void refreshResponseCreatesSessionAndRecordsTokenRefreshPath() {
		String newRefresh = jwt("{\"id\":\"r2\"}");
		String auth = jwt("{\"username\":\"alice\"}");
		registry.processMessage(
				buildMessageWithResponse("POST /refresh HTTP/1.1", "Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken=" + newRefresh
								+ "; Path=/; HttpOnly\r\n\r\n{\"token\":\"" + auth + "\"}"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals(auth, material.getAuthToken());
		assertEquals(newRefresh, material.getRefreshToken().orElse(null));
		assertEquals("/refresh", material.getTokenRefreshPath().orElse(null));
	}

	@Test
	public void csrfOnlyResponseWithoutRefreshCookieIsNotStashed() {
		registry.processMessage(buildMessageWithResponse("GET /csrf HTTP/1.1", "",
				"HTTP/1.1 200 OK\r\nSet-Cookie: csrfToken=csrf-stashed; Path=/\r\n\r\n{}"));
		registry.processMessage(
				buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), jwt("{\"id\":\"r1\"}"), "/protected"));
		assertFalse(registry.get("alice").orElseThrow().getCsrfToken().isPresent());
	}

	@Test
	public void processMessageRecordsNewSessionAndChangesButNotUnchangedRepeats() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1"));
		registry.processMessage(buildMessage(token1, "csrf-1"));
		registry.processMessage(buildMessage(token2, "csrf-2"));

		assertEquals(2, registry.getHistory().size());
		assertEquals(ExchangeRecord.Kind.PROVIDED_AUTH_MATERIAL, registry.getHistory().snapshot().get(0).kind());
		assertTrue(registry.getHistory().snapshot().get(0).reason().contains("CSRF"));
		assertTrue(registry.getHistory().snapshot().get(1).reason().contains("New session"));
	}

	@Test
	public void processMessageWithUnusableMaterialRecordsNothing() {
		registry.processMessage(buildMessage("not-a-jwt", null));
		assertEquals(0, registry.getHistory().size());
	}

	@Test
	public void clearAlsoClearsHistory() {
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), "csrf-1"));
		assertEquals(1, registry.getHistory().size());
		registry.clear();
		assertEquals(0, registry.getHistory().size());
	}
}
