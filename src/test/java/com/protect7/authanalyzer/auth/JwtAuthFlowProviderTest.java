package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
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

	@Test
	public void reportsHeadersToRemoveIncludingCookie() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		assertEquals(java.util.List.of("Authorization", "X-CSRF-Token", "Cookie"), provider.authHeadersToRemove());
	}

	@Test
	public void reportsHeadersToReplaceWithoutCookie() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		assertEquals(java.util.List.of("Authorization", "X-CSRF-Token"), provider.authHeadersToReplace());
	}

	@Test
	public void rejectsBlankUsernameClaim() {
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider("  "));
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider(null));
	}

	@Test
	public void extractsWithCustomAuthHeaderName() {
		String token = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider("username", "X-Custom-Auth", "X-Custom-CSRF", "refreshToken",
				"refreshToken").extractSession(message("X-Custom-Auth: Bearer " + token, null));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
	}

	@Test
	public void rejectsTokenWithNonJsonPayload() {
		String token = b64url("{\"alg\":\"HS256\"}") + "." + b64url("not json at all") + "." + b64url("sig");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsTokenWithInvalidPayloadBase64() {
		String token = b64url("{\"alg\":\"HS256\"}") + "." + "@@invalid%%base64%%" + "." + b64url("sig");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void refreshTokenComesFromUnquotedCookieValue() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: refreshToken=abc123; Path=/\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("abc123", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshTokenSkipsUnrelatedCookies() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: other=x; Path=/\r\nSet-Cookie: refreshToken=true-token; Path=/\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("true-token", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshTokenHandlesMalformedCookieParts() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: not-a-cookie-part\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void refreshTokenFallsBackToJsonWhenSetCookieMissing() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"refreshToken\":\"json-token-1\"}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("json-token-1", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshTokenNullWhenJsonUnparseable() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nthis is not json";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void refreshTokenNullWhenJsonFieldIsBlank() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"refreshToken\":\"  \"}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void refreshTokenNullWhenJsonFieldNotPrimitive() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"refreshToken\":{\"nested\":true}}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void rejectsTokenWithBlankPayloadSegment() {
		String token = b64url("{\"alg\":\"HS256\"}") + "." + "" + "." + b64url("sig");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void extractsDespiteUnrelatedHeaders() {
		String token = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(message("X-Custom-Header: ignored\r\nAuthorization: Bearer " + token, null));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
	}

	@Test
	public void rejectsBearerWithEmptyToken() {
		HttpRequestResponse message = message("Authorization: Bearer ", null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsBlankClaim() {
		String token = jwt("{\"username\":\"\"}");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void csrfAbsentWhenHeaderValueBlank() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nX-CSRF-Token:\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfToken().isPresent());
	}

	@Test
	public void refreshTokenNullWhenJsonBodyLacksField() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"other\":\"x\"}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void singleCharCookieValueIsReturned() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: refreshToken=q; Path=/\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("q", material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshTokenNullWhenCookieValueEmpty() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nSet-Cookie: refreshToken=; Path=/\r\n\r\n";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void extractsWithNullResponse() {
		String token = jwt("{\"username\":\"alice\"}");
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), null);
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfToken().isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void rejectsMessageWithNullRequest() {
		String token = jwt("{\"username\":\"alice\"}");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(null,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void rejectsNullClaimValue() {
		String token = jwt("{\"username\":null}");
		HttpRequestResponse message = message("Authorization: Bearer " + token, null);
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
	}

	@Test
	public void refreshTokenNullWhenBodyBlank() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n   ";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void refreshTokenNullWhenJsonFieldNull() {
		String token = jwt("{\"username\":\"alice\"}");
		String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"refreshToken\":null}";
		HttpRequestResponse message = HttpRequestResponse
				.httpRequestResponse(requestWithAuth("Authorization: Bearer " + token), responseWith(response));
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void honoursCustomAuthAndCsrfHeaderNames() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider("username", "X-Auth-Token", "X-Custom-CSRF",
				"refreshToken", "refreshToken");
		assertEquals(java.util.List.of("X-Auth-Token", "X-Custom-CSRF", "Cookie"), provider.authHeadersToRemove());
		assertEquals(java.util.List.of("X-Auth-Token", "X-Custom-CSRF"), provider.authHeadersToReplace());
	}
}
