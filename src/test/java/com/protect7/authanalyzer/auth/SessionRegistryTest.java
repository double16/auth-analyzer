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
import java.util.Optional;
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

	private static HttpRequestResponse buildMessageWithResponseCsrfHeader(String token, String csrf, String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1", "Authorization: Bearer " + token,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: " + csrf + "\r\n\r\n{}");
	}

	private static HttpRequestResponse buildMessageWithResponseCsrfCookie(String token, String csrf, String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1", "Authorization: Bearer " + token,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=" + csrf
						+ "; Path=/\r\n\r\n{}");
	}

	private static HttpRequestResponse buildMessageWithResponseAuth(String requestToken, String responseToken,
			String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1", "Authorization: Bearer " + requestToken,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + responseToken + "\"}");
	}

	private static HttpRequestResponse buildMessageOn(HttpService service, String token, String csrfHeaderValue,
			String path) {
		String requestHeaders = "GET " + path + " HTTP/1.1\r\nHost: " + service.host() + "\r\nAuthorization: Bearer "
				+ token + "\r\n";
		if (csrfHeaderValue != null) {
			requestHeaders += "X-CSRF-Token: " + csrfHeaderValue + "\r\n";
		}
		return HttpRequestResponse.httpRequestResponse(HttpRequest.httpRequest(service, requestHeaders + "\r\n"),
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));
	}

	private static HttpRequestResponse buildMessageWithResponseAuthOn(HttpService service, String requestToken,
			String responseToken, String path) {
		return HttpRequestResponse.httpRequestResponse(
				HttpRequest.httpRequest(service,
						"GET " + path + " HTTP/1.1\r\nHost: " + service.host() + "\r\nAuthorization: Bearer "
								+ requestToken + "\r\n\r\n"),
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\""
						+ responseToken + "\"}"));
	}

	private static HttpRequestResponse buildMessageWithResponseCsrfHeaderOn(HttpService service, String token,
			String csrf, String path) {
		return HttpRequestResponse.httpRequestResponse(
				HttpRequest.httpRequest(service,
						"GET " + path + " HTTP/1.1\r\nHost: " + service.host() + "\r\nAuthorization: Bearer " + token
								+ "\r\n\r\n"),
				HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: " + csrf + "\r\n\r\n{}"));
	}

	private static HttpRequestResponse buildMessageWithResponseAuthCarryingCsrf(String requestToken, String requestCsrf,
			String responseToken, String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1",
				"Authorization: Bearer " + requestToken + "\r\nX-CSRF-Token: " + requestCsrf,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + responseToken + "\"}");
	}

	private static HttpRequestResponse buildMessageWithResponseCsrfHeaderCarryingCsrf(String token, String requestCsrf,
			String responseCsrf, String path) {
		return buildMessageWithResponse("GET " + path + " HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nX-CSRF-Token: " + requestCsrf,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: " + responseCsrf + "\r\n\r\n{}");
	}

	private void fireListener(AtomicInteger count) {
		// count incremented by the listener below
	}

	@Test
	public void pendingCsrfHeaderFillsCookieOnlySessionAndRecordsCapture() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nCookie: refreshToken=refresh-1; csrfToken=old-cookie",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));
		AuthMaterial before = registry.get("alice").get();
		assertEquals("old-cookie", before.getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertFalse(before.getCsrfHeaderToken().isPresent());

		// A request carrying only the refresh token gets a new CSRF header issued;
		// with no auth token this is held as a pending update.
		registry.processMessage(buildMessageWithResponse("GET /refresh-csrf HTTP/1.1", "Cookie: refreshToken=refresh-1",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: new-header\r\n\r\n{}"));
		assertEquals("old-cookie", registry.get("alice").get().getCsrfToken().orElse(null));

		// The next request carrying that refresh token (and only the old CSRF
		// cookie) picks the pending header up.
		registry.processMessage(buildMessageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nCookie: refreshToken=refresh-1; csrfToken=old-cookie",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));

		AuthMaterial after = registry.get("alice").get();
		assertEquals("new-header", after.getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("old-cookie", after.getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertEquals("/refresh-csrf", after.getCsrfRefreshPath().orElse(null));
		assertTrue(after.getCsrfRefreshRequest().isPresent());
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
	public void newSessionSetsNoRefreshPaths() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		// First sighting via request-carried tokens is not a refresh of either kind.
		assertFalse(material.getTokenRefreshPath().isPresent());
		assertFalse(material.getTokenRefreshRequest().isPresent());
		assertFalse(material.getCsrfRefreshPath().isPresent());
		assertFalse(material.getCsrfRefreshRequest().isPresent());
	}

	@Test
	public void responseIssuedTokenChangeCapturesNewTokenRefreshPath() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseAuth(token1, token2, "/refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/refresh", material.getTokenRefreshPath().orElse(null));
		assertTrue(material.getTokenRefreshRequest().isPresent());
		assertEquals(token2, material.getAuthToken());
	}

	@Test
	public void requestCarriedTokenChangeDoesNotCaptureTokenRefreshPath() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1", "/login"));
		registry.processMessage(buildMessage(token2, "csrf-1", "/refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals(token2, material.getAuthToken());
		assertFalse(material.getTokenRefreshPath().isPresent());
		assertFalse(material.getTokenRefreshRequest().isPresent());
	}

	@Test
	public void firstSightingResponseIssuedTokenDoesNotCaptureTokenRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessageWithResponseAuth(token, jwt("{\"username\":\"alice\",\"x\":2}"), "/login"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertFalse(material.getTokenRefreshPath().isPresent());
	}

	@Test
	public void initialRefreshExchangeWithoutAuthTokenCapturesTokenRefreshPath() {
		// The refresh endpoint is called to get the initial auth token: no auth
		// token in the request, only a refresh-token cookie; the auth token comes
		// solely from the response.
		String newRefresh = jwt("{\"id\":\"r2\"}");
		String auth = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessageWithResponse("POST /api/auth/refresh HTTP/1.1",
				"Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken=" + newRefresh
						+ "; Path=/; HttpOnly\r\n\r\n{\"token\":\"" + auth + "\"}"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals(auth, material.getAuthToken());
		assertEquals(newRefresh, material.getRefreshToken().orElse(null));
		assertEquals("/api/auth/refresh", material.getTokenRefreshPath().orElse(null));
		assertTrue(material.getTokenRefreshRequest().isPresent());
	}

	@Test
	public void initialRefreshExchangeWithAuthTokenAndRefreshCookieCapturesTokenRefreshPath() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessageWithResponse("GET /refresh HTTP/1.1",
				"Authorization: Bearer " + token1 + "\r\nCookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + token2 + "\"}"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals(token2, material.getAuthToken());
		assertEquals("/refresh", material.getTokenRefreshPath().orElse(null));
	}

	@Test
	public void sameResponseIssuedTokenKeepsPreviousTokenRefreshCapture() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, null, "/login"));
		registry.processMessage(buildMessageWithResponseAuth(token1, token2, "/refresh"));
		registry.processMessage(buildMessageWithResponseAuth(token2, token2, "/other"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/refresh", material.getTokenRefreshPath().orElse(null));
	}

	@Test
	public void csrfChangeCapturesNewCsrfRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-2", "/csrf-refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
		assertTrue(material.getCsrfRefreshRequest().isPresent());
		assertEquals("csrf-2", material.getCsrfToken().orElse(null));
	}

	@Test
	public void responseIssuedCsrfCookieCapturesNewCsrfRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfCookie(token, "csrf-2", "/csrf-cookie"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/csrf-cookie", material.getCsrfRefreshPath().orElse(null));
		assertEquals("csrf-2", material.getCsrfToken().orElse(null));
	}

	@Test
	public void requestCarriedCsrfChangeDoesNotCaptureCsrfRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		// The request carries a new CSRF token (e.g. POST /api/auth/refresh)
		// but the response issues none: no refresh endpoint is credited.
		registry.processMessage(buildMessage(token, "csrf-2", "/api/auth/refresh"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-2", material.getCsrfToken().orElse(null));
		assertFalse(material.getCsrfRefreshPath().isPresent());
		assertFalse(material.getCsrfRefreshRequest().isPresent());
	}

	@Test
	public void firstSightingResponseIssuedCsrfDoesNotCaptureCsrfRefreshPath() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-1", "/login"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-1", material.getCsrfToken().orElse(null));
		assertFalse(material.getCsrfRefreshPath().isPresent());
	}

	@Test
	public void sameResponseIssuedCsrfKeepsPreviousCsrfRefreshCapture() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-2", "/other"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void unchangedMaterialKeepsPreviousRefreshCaptures() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-2", "/csrf-refresh"));
		// same token and CSRF at a different path: no refresh, no new capture
		registry.processMessage(buildMessage(token, "csrf-2", "/other"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertFalse(material.getTokenRefreshPath().isPresent());
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void csrfAbsenceRetainsCsrfAndRefreshCapture() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(token, "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessage(token, null, "/no-csrf"));

		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-2", material.getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
		assertTrue(material.getCsrfRefreshRequest().isPresent());
	}

	@Test
	public void csrfAbsenceDoesNotNotifyWhenMaterialUnchanged() {
		AtomicInteger notifications = new AtomicInteger(0);
		registry.addListener(notifications::incrementAndGet);

		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1"));
		registry.processMessage(buildMessage(token, null, "/no-csrf"));

		assertEquals(1, notifications.get());
		assertEquals("csrf-1", registry.get("alice").get().getCsrfToken().orElse(null));
	}

	@Test
	public void absentCsrfSlotsAreRetainedIndependently() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nX-CSRF-Token: csrf-1\r\nCookie: csrfToken=cookie-1",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));

		// Header present, cookie absent: header replaces, cookie retained.
		registry.processMessage(buildMessage(token, "csrf-2", "/header-only"));
		AuthMaterial afterHeaderOnly = registry.get("alice").get();
		assertEquals("csrf-2", afterHeaderOnly.getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("cookie-1", afterHeaderOnly.getCsrfCookieToken().map(LocatedToken::value).orElse(null));

		// Cookie present, header absent: cookie replaces, header retained.
		registry.processMessage(buildMessageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nCookie: csrfToken=cookie-2",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));
		AuthMaterial afterCookieOnly = registry.get("alice").get();
		assertEquals("csrf-2", afterCookieOnly.getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("cookie-2", afterCookieOnly.getCsrfCookieToken().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void presentCsrfHeaderUnderDifferentNameReplacesStoredHeader() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, "csrf-1"));
		registry.processMessage(buildMessageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + token + "\r\nX-XSRF-Token: csrf-2",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));

		LocatedToken header = registry.get("alice").get().getCsrfHeaderToken().orElse(null);
		assertTrue(header != null);
		assertEquals("X-XSRF-Token", header.name());
		assertEquals("csrf-2", header.value());
	}

	@Test
	public void authTokenChangeWithCsrfAbsentRetainsCsrf() {
		String token1 = jwt("{\"username\":\"alice\"}");
		String token2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(token1, "csrf-1"));
		registry.processMessage(buildMessage(token2, null, "/no-csrf"));

		AuthMaterial material = registry.get("alice").get();
		assertEquals(token2, material.getAuthToken());
		assertEquals("csrf-1", material.getCsrfToken().orElse(null));
	}

	@Test
	public void firstSightingWithoutCsrfStoresNoCsrf() {
		String token = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(token, null, "/no-csrf"));

		AuthMaterial material = registry.get("alice").get();
		assertFalse(material.getCsrfToken().isPresent());
		assertFalse(material.getCsrfHeaderToken().isPresent());
		assertFalse(material.getCsrfCookieToken().isPresent());
	}

	@Test
	public void tokenRefreshCapturePropagatesToEquivalentSessionOnSameHost() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		String bob = jwt("{\"username\":\"bob\"}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessage(bob, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/refresh"));

		AuthMaterial peer = registry.get("bob").orElse(null);
		assertTrue(peer != null);
		assertEquals("/refresh", peer.getTokenRefreshPath().orElse(null));
		assertTrue(peer.getTokenRefreshRequest().isPresent());
		assertEquals(bob, peer.getAuthToken());
		assertEquals("example.com:443:true", peer.getHostKey().orElse(null));
	}

	@Test
	public void csrfRefreshCapturePropagatesToEquivalentSessionOnSameHost() {
		String alice = jwt("{\"username\":\"alice\"}");
		String bob = jwt("{\"username\":\"bob\"}");
		registry.processMessage(buildMessage(alice, "csrf-1", "/login"));
		registry.processMessage(buildMessage(bob, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseCsrfHeader(alice, "csrf-2", "/csrf-refresh"));

		assertEquals("/csrf-refresh", registry.get("bob").orElseThrow().getCsrfRefreshPath().orElse(null));
		assertEquals("csrf-1", registry.get("bob").orElseThrow().getCsrfToken().orElse(null));
	}

	@Test
	public void refreshCaptureDoesNotPropagateAcrossPortTlsOrShape() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessageOn(HttpService.httpService("example.com", 8443, true),
				jwt("{\"username\":\"carol\"}"), "csrf-1", "/login"));
		registry.processMessage(buildMessageOn(HttpService.httpService("example.com", 443, false),
				jwt("{\"username\":\"dave\"}"), "csrf-1", "/login"));
		registry.processMessage(buildMessageOn(HttpService.httpService("other.com", 443, true),
				jwt("{\"username\":\"erin\"}"), "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithRefreshCookie(jwt("{\"username\":\"frank\"}"), jwt("{\"id\":\"r1\"}"), "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/refresh"));

		for (String username : List.of("carol", "dave", "erin", "frank")) {
			assertFalse(username + " must not inherit",
					registry.get(username).orElseThrow().getTokenRefreshPath().isPresent());
		}
	}

	@Test
	public void refreshCapturePropagationDoesNotOverwriteExistingPeerCapture() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		String bob1 = jwt("{\"username\":\"bob\"}");
		String bob2 = jwt("{\"username\":\"bob\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessage(bob1, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/alice-refresh"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(bob1, "csrf-1", bob2, "/bob-refresh"));

		assertEquals("/alice-refresh", registry.get("alice").orElseThrow().getTokenRefreshPath().orElse(null));
		assertEquals("/bob-refresh", registry.get("bob").orElseThrow().getTokenRefreshPath().orElse(null));
	}

	@Test
	public void newEquivalentSessionInheritsExistingRefreshCaptures() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(alice1, "csrf-1", "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-2", alice2, "/refresh"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));

		AuthMaterial bob = registry.get("bob").orElseThrow();
		assertEquals("/refresh", bob.getTokenRefreshPath().orElse(null));
		assertEquals("/csrf-refresh", bob.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void sessionFirstSeenWithoutRefreshTokenInheritsCaptureOnLaterSightings() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessageWithRefreshCookie(alice1, jwt("{\"id\":\"r1\"}"), "/login"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponse("GET /refresh HTTP/1.1",
				"Authorization: Bearer " + alice1 + "\r\nCookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + alice2 + "\"}"));
		assertFalse(registry.get("bob").orElseThrow().getTokenRefreshPath().isPresent());
		registry.processMessage(buildMessageWithRefreshCookie(jwt("{\"username\":\"bob\",\"x\":2}"),
				jwt("{\"id\":\"r1\"}"), "/protected"));

		assertEquals("/refresh", registry.get("bob").orElseThrow().getTokenRefreshPath().orElse(null));
		assertTrue(registry.get("bob").orElseThrow().getTokenRefreshRequest().isPresent());
	}

	@Test
	public void refreshCapturePropagatesToSessionDifferingOnlyInCsrfPresence() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), null, "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/refresh"));

		assertEquals("/refresh", registry.get("bob").orElseThrow().getTokenRefreshPath().orElse(null));
	}

	@Test
	public void newSessionDoesNotInheritAcrossHostOrShape() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/refresh"));
		registry.processMessage(buildMessageOn(HttpService.httpService("example.com", 8443, true),
				jwt("{\"username\":\"carol\"}"), "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithRefreshCookie(jwt("{\"username\":\"frank\"}"), jwt("{\"id\":\"r1\"}"), "/login"));

		assertFalse(registry.get("carol").orElseThrow().getTokenRefreshPath().isPresent());
		assertFalse(registry.get("frank").orElseThrow().getTokenRefreshPath().isPresent());
	}

	@Test
	public void newSessionInheritsTokenOnlyCapture() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-1", alice2, "/refresh"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));

		AuthMaterial bob = registry.get("bob").orElseThrow();
		assertEquals("/refresh", bob.getTokenRefreshPath().orElse(null));
		assertFalse(bob.getCsrfRefreshPath().isPresent());
	}

	@Test
	public void newSessionInheritsCsrfOnlyCapture() {
		String alice = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(alice, "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(alice, "csrf-1", "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));

		AuthMaterial bob = registry.get("bob").orElseThrow();
		assertFalse(bob.getTokenRefreshPath().isPresent());
		assertEquals("/csrf-refresh", bob.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void csrfPropagationDoesNotOverwriteExistingPeerCapture() {
		String alice = jwt("{\"username\":\"alice\"}");
		String bob = jwt("{\"username\":\"bob\"}");
		registry.processMessage(buildMessage(alice, "csrf-1", "/login"));
		registry.processMessage(buildMessage(bob, "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(alice, "csrf-1", "csrf-2", "/alice-csrf-refresh"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(bob, "csrf-1", "csrf-3", "/bob-csrf-refresh"));

		assertEquals("/alice-csrf-refresh", registry.get("alice").orElseThrow().getCsrfRefreshPath().orElse(null));
		assertEquals("/bob-csrf-refresh", registry.get("bob").orElseThrow().getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void updateMaterialPreservesHostKeyWhenUpdateLacksIt() {
		registry.replaceAll(List.of(new AuthMaterial("alice", LocatedToken.header("Authorization", "token-a", true),
				null, LocatedToken.header("X-CSRF-Token", "csrf-a", false), null, Instant.now(), "/refresh", null,
				"/csrf-refresh", null, "example.com:443:true")));
		registry.updateMaterial(new AuthMaterial("alice", "token-b", "csrf-b", null, Instant.now()));

		assertEquals("example.com:443:true", registry.get("alice").orElseThrow().getHostKey().orElse(null));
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
	public void closeProviderClosesCurrentProviderAndSwallowsErrors() {
		boolean[] closed = {false};
		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "Closing";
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
			public void close() {
				closed[0] = true;
			}
		});
		registry.closeProvider();
		assertTrue(closed[0]);

		registry.setProvider(new AuthFlowProvider() {
			@Override
			public String name() {
				return "Throwing";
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
			public void close() {
				throw new RuntimeException("close boom");
			}
		});
		registry.closeProvider();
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
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), "csrf-1", "/login"));
		String refresh = jwt("{\"id\":\"r1\"}");
		registry.processMessage(buildMessageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + refresh,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=csrf-stashed; Path=/\r\n\r\n{\"csrfToken\":\"csrf-stashed\"}"));
		assertEquals(1, registry.size());

		registry.processMessage(buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), refresh, "/protected"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-stashed", material.getCsrfToken().orElse(null));
		assertEquals("/csrf", material.getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void stashedCsrfForNewSessionDoesNotCaptureCsrfRefreshPath() {
		String refresh = jwt("{\"id\":\"r1\"}");
		registry.processMessage(buildMessageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + refresh,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=csrf-stashed; Path=/\r\n\r\n{\"csrfToken\":\"csrf-stashed\"}"));
		assertEquals(0, registry.size());

		registry.processMessage(buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), refresh, "/protected"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-stashed", material.getCsrfToken().orElse(null));
		assertFalse(material.getCsrfRefreshPath().isPresent());
	}

	@Test
	public void stashedCsrfEqualToStoredValueKeepsPreviousCsrfRefreshCapture() {
		String refresh = jwt("{\"id\":\"r1\"}");
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\"}"), "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeader(jwt("{\"username\":\"alice\"}"), "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + refresh,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=csrf-2; Path=/\r\n\r\n{}"));

		registry.processMessage(buildMessageWithRefreshCookie(jwt("{\"username\":\"alice\"}"), refresh, "/protected"));
		AuthMaterial material = registry.get("alice").orElse(null);
		assertTrue(material != null);
		assertEquals("csrf-2", material.getCsrfToken().orElse(null));
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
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
	public void refreshResponseForExistingSessionRecordsTokenRefreshPath() {
		String newRefresh = jwt("{\"id\":\"r2\"}");
		String auth = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(jwt("{\"username\":\"alice\",\"x\":1}"), null, "/login"));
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

	@Test
	public void newSessionInheritanceStopsAtFirstMatchingPeerPerKind() {
		String alice1 = jwt("{\"username\":\"alice\"}");
		String alice2 = jwt("{\"username\":\"alice\",\"x\":2}");
		registry.processMessage(buildMessage(alice1, "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(alice1, "csrf-1", "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessageWithResponseAuthCarryingCsrf(alice1, "csrf-2", alice2, "/refresh"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"dave\"}"), "csrf-1", "/login"));

		assertEquals("/refresh", registry.get("dave").orElseThrow().getTokenRefreshPath().orElse(null));
		assertEquals("/csrf-refresh", registry.get("dave").orElseThrow().getCsrfRefreshPath().orElse(null));
	}

	@Test
	public void newSessionInheritanceSkipsPeersWithoutTokenCapture() {
		String alice = jwt("{\"username\":\"alice\"}");
		registry.processMessage(buildMessage(alice, "csrf-1", "/login"));
		registry.processMessage(
				buildMessageWithResponseCsrfHeaderCarryingCsrf(alice, "csrf-1", "csrf-2", "/csrf-refresh"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"bob\"}"), "csrf-1", "/login"));
		registry.processMessage(buildMessage(jwt("{\"username\":\"carol\"}"), "csrf-1", "/login"));

		assertEquals("/csrf-refresh", registry.get("carol").orElseThrow().getCsrfRefreshPath().orElse(null));
		assertFalse(registry.get("carol").orElseThrow().getTokenRefreshPath().isPresent());
	}

	@Test
	public void additionalTokensCapturedOnRefreshAndPreservedOnLaterPlainRequests() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		String deviceRequest = jwt("{\"device\":\"request\"}");
		String deviceResponse = jwt("{\"device\":\"response\"}");
		registry.processMessage(buildMessageWithResponse("POST /api/auth/refresh HTTP/1.1",
				"Authorization: Bearer " + oldAuth + "\r\nX-Device-Token: Bearer " + deviceRequest
						+ "\r\nCookie: refreshToken=refresh-1",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Device-Token: " + deviceResponse
						+ "\r\n\r\n{\"token\":\"" + newAuth + "\"}"));
		assertEquals(1, registry.get("alice").orElseThrow().getAdditionalTokens().size());
		assertEquals(deviceResponse, registry.get("alice").orElseThrow().getAdditionalTokens().get(0).value());
		registry.processMessage(buildMessage(newAuth, null));
		assertEquals(1, registry.get("alice").orElseThrow().getAdditionalTokens().size());
		assertEquals(deviceResponse, registry.get("alice").orElseThrow().getAdditionalTokens().get(0).value());
	}

}
