package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

public class JythonMessageCodecTest extends AbstractTest {

	@Test
	public void roundTripsRequestAndMaterial() {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /api HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer abc\r\nSet-Cookie: x=1\r\n\r\n{\"a\":1}");
		String json = JythonMessageCodec.requestJson(request);
		assertTrue(json.contains("Authorization"));
		HttpRequest rebuilt = JythonMessageCodec.buildRequest(json);
		assertEquals("POST", rebuilt.method());
		assertEquals("Bearer abc", rebuilt.headerValue("Authorization"));
		AuthMaterial material = new AuthMaterial("alice", LocatedToken.header("Authorization", "tok", true), null, null,
				null, null);
		var parsed = JythonMessageCodec.parseMaterial(JythonMessageCodec.materialJson(material));
		assertTrue(parsed.isPresent());
		assertEquals("alice", parsed.get().getUsername());
		assertEquals("tok", parsed.get().getAuthToken());
		assertFalse(JythonMessageCodec.parseMaterial("{\"username\":\"alice\"}").isPresent());
		assertFalse(JythonMessageCodec.parseMaterial("garbage").isPresent());
	}

	@Test
	public void responseJsonParsing() {
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\nX-CSRF-Token: c1\r\n\r\nnope");
		assertTrue(JythonMessageCodec.responseJson(response).contains("\"status\":401"));
	}

	@Test
	public void parsesResponseUpdateAuthTokenAndOlderScriptsWithoutIt() {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		var withAuth = JythonMessageCodec.parseResponseUpdate(
				"{\"auth_token\":{\"kind\":\"HEADER\",\"name\":\"Authorization\",\"value\":\"new-auth\",\"bearer_expected\":true},"
						+ "\"refresh_token\":null,\"csrf_header\":null,\"csrf_cookie\":null}",
				message);
		assertTrue(withAuth.isPresent());
		assertEquals("new-auth", withAuth.get().authTokenValue().orElse(null));
		var withoutAuth = JythonMessageCodec.parseResponseUpdate(
				"{\"auth_token\":null,\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"refreshToken\",\"value\":\"r2\"},"
						+ "\"csrf_header\":null,\"csrf_cookie\":null}",
				message);
		assertTrue(withoutAuth.isPresent());
		assertFalse(withoutAuth.get().authTokenValue().isPresent());
		assertFalse(JythonMessageCodec.parseResponseUpdate(
				"{\"auth_token\":null,\"refresh_token\":null,\"csrf_header\":null,\"csrf_cookie\":null}", message)
				.isPresent());
	}

	@Test
	public void additionalTokensRoundTripAndMissingKeyIsEmpty() {
		AuthMaterial material = new AuthMaterial("alice", LocatedToken.header("Authorization", "tok", true), null, null,
				null, null, null, null, null, null, null,
				java.util.List.of(LocatedToken.header("X-Device-Token", "device-1", true),
						LocatedToken.cookie("deviceCookie", "device-cookie")));
		var parsed = JythonMessageCodec.parseMaterial(JythonMessageCodec.materialJson(material));
		assertTrue(parsed.isPresent());
		assertEquals(material.getAdditionalTokens(), parsed.get().getAdditionalTokens());
		var noKey = JythonMessageCodec.parseMaterial(
				"{\"username\":\"alice\",\"auth_token\":{\"kind\":\"HEADER\",\"name\":\"Authorization\",\"value\":\"t\","
						+ "\"bearer_expected\":true}}");
		assertTrue(noKey.isPresent());
		assertTrue(noKey.get().getAdditionalTokens().isEmpty());
	}

	@Test
	public void parseResponseUpdateAcceptsAdditionalTokensAndSkipsMalformedEntries() {
		HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"POST /refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request,
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		var update = JythonMessageCodec.parseResponseUpdate(
				"{\"refresh_token\":null,\"csrf_header\":null,\"csrf_cookie\":null,\"auth_token\":null,"
						+ "\"additional_tokens\":[\"not-an-object\","
						+ "{\"kind\":\"COOKIE\",\"name\":\"deviceCookie\",\"value\":\"d1\",\"bearer_expected\":false}]}",
				message);
		assertTrue(update.isPresent());
		assertEquals(1, update.get().additionalTokens().size());
		assertEquals("d1", update.get().additionalTokens().get(0).value());
	}
}
