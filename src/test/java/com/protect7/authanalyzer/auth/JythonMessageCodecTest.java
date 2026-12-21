package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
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
	public void responseJsonAndCredentialParsing() {
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 401 Unauthorized\r\nX-CSRF-Token: c1\r\n\r\nnope");
		assertTrue(JythonMessageCodec.responseJson(response).contains("\"status\":401"));
		assertEquals("script-user", JythonMessageCodec
				.parseCredentials("{\"username\":\"script-user\",\"password\":\"p\"}").get("username"));
		assertTrue(JythonMessageCodec.parseCredentials(null).isEmpty());
	}
}
