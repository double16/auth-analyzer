package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class JwtAuthFlowProviderTest extends AbstractTest {

	private static final String HOST = "example.com";

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static HttpRequest requestWithAuth(String rawAuthHeader) {
		HttpService service = HttpService.httpService(HOST, 443, true);
		return HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: " + HOST + "\r\n" + rawAuthHeader + "\r\n\r\n");
	}

	private static HttpResponse responseWith(String rawHeadersAndBody) {
		return HttpResponse.httpResponse(rawHeadersAndBody);
	}

	private static HttpRequestResponse message(String authHeader, String rawBody) {
		HttpService service = HttpService.httpService(HOST, 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: " + HOST + "\r\n" + authHeader + "\r\n\r\n");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
				+ (rawBody == null ? "" : rawBody);
		return HttpRequestResponse.httpRequestResponse(request, responseWith(response));
	}

	@Test
	public void extractsJwtUsernameCsrfAndRefresh() {
		String token = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + "X-Csrf-Token: csrf-token-123\r\n"
				+ "Set-Cookie: refreshToken=refresh-token-456; Path=/; HttpOnly\r\n\r\n"
				+ "{\"refreshToken\":\"unused\"}";
		HttpRequestResponse message = message("Authorization: Bearer " + token, "{\"refreshToken\":\"unused\"}");
		// override the response with the richer one
		HttpRequestResponse rich = HttpRequestResponse.httpRequestResponse(message.request(), responseWith(response));

		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		var material = provider.extractSession(rich);

		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(token, material.get().getAuthToken());
		assertEquals("csrf-token-123", material.get().getCsrfToken().orElse(null));
		assertEquals("refresh-token-456", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshTokenFallsBackToJsonField() {
		String token = jwt("{\"username\":\"bob\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
				+ "{\"refreshToken\":\"refresh-json-token\"}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));

		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		var material = provider.extractSession(message);

		assertTrue(material.isPresent());
		assertEquals("bob", material.get().getUsername());
		assertEquals("refresh-json-token", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void handlesCustomUsernameClaim() {
		String token = jwt("{\"sub\":\"carol\"}");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);

		assertTrue(new JwtAuthFlowProvider("sub").extractSession(message).isPresent());
		assertFalse(new JwtAuthFlowProvider("username").extractSession(message).isPresent());
	}

	@Test
	public void rejectsRequestWithoutAuthorizationHeader() {
		HttpRequestResponse message = message("", null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsNonBearerAuthorizationHeader() {
		HttpRequestResponse message = message("Authorization: Basic abc123", null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsUnparseableJwt() {
		HttpRequestResponse message = message("Authorization: Bearer not-a-jwt", null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsJwtWithNonStringClaim() {
		String token = jwt("{\"username\":{\"nested\":\"object\"}}");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsJwtWithMissingClaim() {
		String token = jwt("{\"sub\":\"dave\"}");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void acceptsLowerCaseSchemeAndHeaderCaseInsensitivity() {
		String token = jwt("{\"username\":\"erin\"}");
		HttpRequestResponse message = message("authorization: bearer " + token, null);
		assertTrue(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void extractCsrfCaseInsensitiveAndMissing() {
		String token = jwt("{\"username\":\"fred\"}");
		String response = "HTTP/1.1 200 OK\r\nX-CSRF-TOKEN: csrf-value\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("csrf-value", material.get().getCsrfToken().orElse(null));
	}

	@Test
	public void csrfAndRefreshAreOptional() {
		String token = jwt("{\"username\":\"gina\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfToken().isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void cookieParsingHandlesQuotedValuesAndCaseInsensitiveName() {
		String token = jwt("{\"username\":\"hank\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: \"RefreshToken\"=\"quoted-token-789\"; Path=/\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("quoted-token-789", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void handlesNullAndEmptyMessage() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		assertFalse(provider.extractSession(null).isPresent());
	}
}
