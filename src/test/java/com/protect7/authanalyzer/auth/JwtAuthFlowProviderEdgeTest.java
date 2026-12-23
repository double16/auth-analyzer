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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class JwtAuthFlowProviderEdgeTest extends AbstractTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static HttpRequestResponse message(String rawRequestHeaders, String rawResponse) {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /protected HTTP/1.1\r\nHost: example.com\r\n" + rawRequestHeaders + "\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(rawResponse));
	}

	@Test
	public void rejectsNullConfigAndNullMessage() {
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider((AuthMaterialConfig) null));
		assertFalse(new JwtAuthFlowProvider().extractSession(null).isPresent());
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(null).isPresent());
		assertFalse(new JwtAuthFlowProvider().requestRefreshTokenValue(null).isPresent());
	}

	@Test
	public void requestRefreshTokenValueReadsConfiguredCookieOnly() {
		String refresh = jwt("{\"id\":\"r1\"}");
		assertEquals(refresh,
				new JwtAuthFlowProvider()
						.requestRefreshTokenValue(
								message("Cookie: refreshToken=" + refresh + "; other=1", "HTTP/1.1 200 OK\r\n\r\n"))
						.orElse(null));
		assertFalse(new JwtAuthFlowProvider()
				.requestRefreshTokenValue(message("Cookie: other=1", "HTTP/1.1 200 OK\r\n\r\n")).isPresent());
	}

	@Test
	public void discoveryListenerFiresOnceAndClearingListenerPreventsNotification() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		List<String> discovered = new ArrayList<>();
		provider.setDiscoveryListener(discovered::add);
		assertTrue(provider
				.extractSession(
						message("Authorization: Bearer " + jwt("{\"user_id\":\"u1\"}"), "HTTP/1.1 200 OK\r\n\r\n"))
				.isPresent());
		assertEquals(List.of("user_id"), discovered);
		assertEquals("user_id", provider.discoveredClaim().orElse(null));
		// Second discovery attempt: claim already frozen, listener not fired again
		provider.extractSession(
				message("Authorization: Bearer " + jwt("{\"login\":\"l1\"}"), "HTTP/1.1 200 OK\r\n\r\n"));
		assertEquals(1, discovered.size());
		provider.setDiscoveryListener(null);
		JwtAuthFlowProvider second = new JwtAuthFlowProvider();
		second.setDiscoveryListener(null);
		assertTrue(second
				.extractSession(
						message("Authorization: Bearer " + jwt("{\"user_id\":\"u2\"}"), "HTTP/1.1 200 OK\r\n\r\n"))
				.isPresent());
	}

	@Test
	public void discoveryListenerWithoutListenerStillFreezes() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		assertTrue(provider.extractSession(
				message("Authorization: Bearer " + jwt("{\"email\":\"e@example.com\"}"), "HTTP/1.1 200 OK\r\n\r\n"))
				.isPresent());
		assertEquals("email", provider.discoveredClaim().orElse(null));
		assertFalse(provider.discoveredClaim().isEmpty());
	}

	@Test
	public void malformedAndQuotedSetCookiesAreHandled() {
		String refresh = jwt("{\"id\":\"r2\"}");
		HttpRequestResponse message = message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: noequals\r\nSet-Cookie: =empty\r\n"
						+ "Set-Cookie: refreshToken=\"" + refresh + "\"; Path=/\r\n\r\n{}");
		var update = new JwtAuthFlowProvider().extractResponseUpdate(message);
		assertTrue(update.isPresent());
		assertEquals(refresh, update.get().refreshToken().value());
	}

	@Test
	public void nonObjectJsonBodyIsIgnoredButContentTypeJsonIsParsed() {
		HttpRequestResponse arrayBody = message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[\"not\",\"an\",\"object\"]");
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(arrayBody).isPresent());
		// JSON-looking body without a JSON content type and without a leading brace is
		// ignored
		HttpRequestResponse plainBody = message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nno-json-here");
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(plainBody).isPresent());
	}

	@Test
	public void bodyCsrfWithNonPrimitiveOrBlankValueIsSkipped() {
		HttpRequestResponse message = message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrfToken\":{\"nested\":1},\"xsrfToken\":\"\"}");
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(message).isPresent());
		HttpRequestResponse good = message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrfToken\":\"  body-csrf  \"}");
		var update = new JwtAuthFlowProvider().extractResponseUpdate(good);
		assertTrue(update.isPresent());
		assertEquals("body-csrf", update.get().csrfToken().orElse(null));
	}

	@Test
	public void cookieOnlyConfigSkipsBodyAuthAndUsesCookieAuth() {
		AuthMaterialConfig cookieOnly = new AuthMaterialConfig(java.util.Optional.of("username"), List.of(),
				List.of(new AuthMaterialConfig.CookieSource("session")));
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(cookieOnly);
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequestResponse message = message("Cookie: session=" + auth,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + jwt("{\"username\":\"bob\"}")
						+ "\"}");
		var session = provider.extractSession(message);
		assertTrue(session.isPresent());
		assertEquals("alice", session.get().getUsername());
		assertEquals(auth, session.get().getAuthToken());
	}

	@Test
	public void bearerTokenWithOnlyWhitespaceAfterSchemeIsRejected() {
		assertFalse(new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer   ", "HTTP/1.1 200 OK\r\n\r\n")).isPresent());
	}

	@Test
	public void discoveryCountsListenerExactlyOnceAcrossManyExtractions() {
		AtomicInteger calls = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		provider.setDiscoveryListener(claim -> calls.incrementAndGet());
		for (int i = 0; i < 3; i++) {
			provider.extractSession(
					message("Authorization: Bearer " + jwt("{\"user\":\"u\"}"), "HTTP/1.1 200 OK\r\n\r\n"));
		}
		assertEquals(1, calls.get());
	}
}
