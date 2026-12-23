package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.google.gson.JsonArray;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public class JythonMessageCodecEdgeTest extends AbstractTest {

	private static HttpRequest request(String raw) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), raw);
	}

	@Test
	public void nullInputsYieldNullJson() {
		assertEquals("null", JythonMessageCodec.requestJson(null));
		assertEquals("null", JythonMessageCodec.responseJson(null));
		assertEquals("null", JythonMessageCodec.messageJson(null));
		assertEquals("null", JythonMessageCodec.materialJson(null));
		assertTrue(JythonMessageCodec.locatedJson(null).isJsonNull());
		assertTrue(JythonMessageCodec.headersJson(null).size() == 0);
	}

	@Test
	public void messageJsonJoinsRequestAndResponse() {
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(
				request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"),
				HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}"));
		String json = JythonMessageCodec.messageJson(message);
		assertTrue(json.contains("\"method\":\"GET\""));
		assertTrue(json.contains("\"status\":200"));
		assertTrue(json.contains("\n"));
	}

	@Test
	public void headersJsonSkipsNullsAndBlankValues() {
		JsonArray array = JythonMessageCodec.headersJson(
				Arrays.asList(HttpHeader.httpHeader("X-A", "1"), null, HttpHeader.httpHeader("X-B", null)));
		assertEquals(2, array.size());
		assertEquals("", array.get(1).getAsJsonArray().get(1).getAsString());
		assertTrue(JythonMessageCodec.headersJson(List.of()).size() == 0);
	}

	@Test
	public void parseLocatedVariants() {
		assertFalse(JythonMessageCodec.parseLocated(null).isPresent());
		assertFalse(JythonMessageCodec.parseLocated(JsonParser.parseString("null")).isPresent());
		assertFalse(JythonMessageCodec.parseLocated(JsonParser.parseString("\"x\"")).isPresent());
		assertFalse(JythonMessageCodec.parseLocated(JsonParser.parseString("{\"name\":\"H\"}")).isPresent());
		assertFalse(JythonMessageCodec.parseLocated(JsonParser.parseString("{\"value\":\"v\"}")).isPresent());
		assertFalse(JythonMessageCodec.parseLocated(JsonParser.parseString("{\"name\":\" \",\"value\":\"v\"}"))
				.isPresent());
		var cookie = JythonMessageCodec.parseLocated(JsonParser
				.parseString("{\"kind\":\"cookie\",\"name\":\"s\",\"value\":\"1\",\"bearer_expected\":true}"));
		assertTrue(cookie.isPresent());
		assertEquals(LocatedToken.Kind.COOKIE, cookie.get().kind());
		var header = JythonMessageCodec.parseLocated(
				JsonParser.parseString("{\"kind\":\"OTHER\",\"name\":\"H\",\"value\":\"v\",\"bearer_expected\":true}"));
		assertEquals(LocatedToken.Kind.HEADER, header.get().kind());
		assertTrue(header.get().bearerExpected());
	}

	@Test
	public void parseMaterialRejectsMissingUsernameOrAuth() {
		assertFalse(JythonMessageCodec.parseMaterial("").isPresent());
		assertFalse(JythonMessageCodec.parseMaterial("[]").isPresent());
		assertFalse(JythonMessageCodec.parseMaterial("{\"auth_token\":{\"name\":\"H\",\"value\":\"v\"}}").isPresent());
		assertFalse(JythonMessageCodec.parseMaterial("{\"username\":\"alice\",\"auth_token\":{\"name\":\"H\"}}")
				.isPresent());
		assertTrue(JythonMessageCodec
				.parseMaterial("{\"username\":\"alice\",\"auth_token\":{\"name\":\"H\",\"value\":\"v\"}}").isPresent());
	}

	@Test
	public void parseResponseUpdateWithNullMessageAndSourcePathFallback() {
		var update = JythonMessageCodec
				.parseResponseUpdate("{\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"r\",\"value\":\"1\"}}", null);
		assertTrue(update.isPresent());
		assertNull(update.get().sourcePath());
		assertNull(update.get().sourceRequest());
		HttpRequest req = request("GET /from-request HTTP/1.1\r\nHost: example.com\r\n\r\n");
		var fallback = JythonMessageCodec.parseResponseUpdate(
				"{\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"r\",\"value\":\"1\"}}",
				HttpRequestResponse.httpRequestResponse(req, null));
		assertEquals("/from-request", fallback.get().sourcePath());
		var explicit = JythonMessageCodec.parseResponseUpdate(
				"{\"refresh_token\":{\"kind\":\"COOKIE\",\"name\":\"r\",\"value\":\"1\"},\"source_path\":\"/explicit\"}",
				HttpRequestResponse.httpRequestResponse(req, null));
		assertEquals("/explicit", explicit.get().sourcePath());
		assertFalse(JythonMessageCodec.parseResponseUpdate("garbage", null).isPresent());
	}

	@Test
	public void parseStringArrayAndBooleanHandleMalformedInput() {
		assertTrue(JythonMessageCodec.parseStringArray("garbage").isEmpty());
		assertTrue(JythonMessageCodec.parseStringArray("{\"a\":1}").isEmpty());
		assertEquals(List.of("a", "42", "b", "true"),
				JythonMessageCodec.parseStringArray("[\"a\", 42, \"b\", null, true]"));
		assertFalse(JythonMessageCodec.parseBoolean(null));
		assertTrue(JythonMessageCodec.parseBoolean("true"));
		assertTrue(JythonMessageCodec.parseBoolean("\"true\""));
		assertFalse(JythonMessageCodec.parseBoolean("garbage"));
		assertFalse(JythonMessageCodec.parseBoolean("123"));
	}

	@Test
	public void buildRequestRejectsUnusableJson() {
		assertNull(JythonMessageCodec.buildRequest(null));
		assertNull(JythonMessageCodec.buildRequest("  "));
		assertNull(JythonMessageCodec.buildRequest("[]"));
		assertNull(JythonMessageCodec.buildRequest("{\"url\":\"https://example.com/x\"}"));
		assertNull(JythonMessageCodec.buildRequest("{\"method\":\"GET\"}"));
		assertNull(JythonMessageCodec.buildRequest("{\"method\":\" \",\"url\":\"https://example.com/x\"}"));
	}

	@Test
	public void buildRequestWithoutServiceUsesUrlAndSkipsMalformedHeaderPairs() {
		HttpRequest built = JythonMessageCodec.buildRequest(
				"{\"method\":\"PUT\",\"url\":\"https://example.com/no-service?x=1\",\"headers\":[[\"X-A\",\"1\"],\"junk\",[\"only-one\"],[\"X-B\",2]],\"body\":\"hello\"}");
		assertEquals("PUT", built.method());
		assertTrue(built.url().contains("no-service"));
		assertEquals("hello", built.bodyToString());
		// The URL fallback does not replay headers; only the service path does.
		assertNull(built.headerValue("X-A"));
	}

	@Test
	public void buildRequestWithServiceWithoutHostFallsBackToUrl() {
		HttpRequest built = JythonMessageCodec.buildRequest(
				"{\"method\":\"GET\",\"url\":\"https://fallback.example/x\",\"path\":\"/x\",\"service\":{\"port\":8443}}");
		assertEquals("GET", built.method());
		assertTrue(built.url().contains("fallback.example"));
	}

	@Test
	public void responseRawAndBodyHelpers() {
		String raw = JythonMessageCodec.responseRaw(JsonParser.parseString(
				"{\"status\":404,\"reason\":\"Not Found\",\"headers\":[[\"X-A\",\"1\"],\"junk\"],\"body\":\"missing\"}")
				.getAsJsonObject());
		assertTrue(raw.startsWith("HTTP/1.1 404 Not Found"));
		assertTrue(raw.contains("X-A: 1"));
		assertTrue(raw.endsWith("missing"));
		String defaults = JythonMessageCodec.responseRaw(JsonParser.parseString("{}").getAsJsonObject());
		assertTrue(defaults.startsWith("HTTP/1.1 200 OK"));
		assertEquals(0, JythonMessageCodec.bodyBytes(null).length);
		assertEquals(3, JythonMessageCodec.bodyBytes("abc").length);
		assertEquals(0, JythonMessageCodec.bodyByteArray(null).getBytes().length);
		assertEquals(2, JythonMessageCodec.bodyByteArray("ab").getBytes().length);
	}

	@Test
	public void valueHelpersHandleMissingAndWrongTypes() {
		com.google.gson.JsonObject obj = JsonParser
				.parseString("{\"s\":\"v\",\"blank\":\" \",\"num\":42,\"bool\":true,\"obj\":{}}").getAsJsonObject();
		assertEquals("v", JythonMessageCodec.stringValue(obj, "s"));
		assertNull(JythonMessageCodec.stringValue(obj, "blank"));
		assertNull(JythonMessageCodec.stringValue(obj, "missing"));
		assertTrue(JythonMessageCodec.booleanValue(obj, "bool"));
		assertFalse(JythonMessageCodec.booleanValue(obj, "num"));
		assertFalse(JythonMessageCodec.booleanValue(obj, "missing"));
		assertEquals(42, JythonMessageCodec.numberValue(obj, "num", 1));
		assertEquals(7, JythonMessageCodec.numberValue(obj, "s", 7));
		assertEquals(9, JythonMessageCodec.numberValue(obj, "missing", 9));
		assertNull(JythonMessageCodec.parseObject(null));
		assertNull(JythonMessageCodec.parseObject("[]"));
	}
}
