package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertEquals;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

import com.protect7.authanalyzer.auth.JwtAuthFlowProvider;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.entities.TokenPriority;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.support.AbstractTest;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

public class RequestModifHelperTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		SessionRegistry.getInstance().setProvider(new JwtAuthFlowProvider());
	}

	private static HttpRequest makeRequest(String raw) {
		HttpService service = HttpService.httpService("example.com", 80, false);
		return HttpRequest.httpRequest(service, ByteArray.byteArray(raw.getBytes()));
	}

	private static Session makeSession(String name, ArrayList<Token> tokens, ArrayList<MatchAndReplace> macros) {
		return new Session(name, "", false, "", false, false, null, false, tokens, macros, null);
	}

	private static Token token(String name, String value, EnumSet<TokenLocation> locations) {
		return new TokenBuilder().setName(name).setValue(value).setTokenLocationSet(locations).setIsUrlEncoded(false)
				.build();
	}

	@Test
	public void getModifiedHeadersReplacesOnlyPresentCookiesPreservingOtherCookies() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: session=new\nCookie: a=1");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: session=original; theme=dark");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("Cookie: session=new; theme=dark", modified.get(1));
	}

	@Test
	public void getModifiedHeadersLeavesCookiesAbsentWhenNoCookieHeaderExists() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: a=1\nCookie: b=2");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersLeavesAbsentNonCookieHeaderAbsent() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Authorization: Bearer new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Keep: 1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("X-Keep: 1", modified.get(1));
	}

	@Test
	public void getModifiedHeadersAddsAbsentHeaderWhenAddIfMissing() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setAddIfMissing(true);
		session.setHeadersToReplace("Authorization: Bearer new\nX-Keep: changed");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Keep: 1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(3, modified.size());
		assertEquals("X-Keep: changed", modified.get(1));
		assertEquals("Authorization: Bearer new", modified.get(2));
	}

	@Test
	public void getModifiedHeadersAppendsSurplusLinesWhenAddIfMissing() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setAddIfMissing(true);
		session.setHeadersToReplace("X-Test: a\nX-Test: b");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(3, modified.size());
		assertEquals("X-Test: a", modified.get(1));
		assertEquals("X-Test: b", modified.get(2));
	}

	@Test
	public void getModifiedHeadersAddsCookiesWhenAddIfMissing() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setAddIfMissing(true);
		session.setHeadersToReplace("Cookie: a=1\nCookie: b=2");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("Cookie: a=1; b=2", modified.get(1));
	}

	@Test
	public void getModifiedHeadersAddsMissingCookiesPreservingExistingWhenAddIfMissing() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setAddIfMissing(true);
		session.setHeadersToReplace("Cookie: session=new; added=1");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: session=original; theme=dark");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: session=new; theme=dark; added=1", modified.get(1));
	}

	@Test
	public void getModifiedHeadersDoesNotAddBareCookieRemovalWhenAddIfMissing() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setAddIfMissing(true);
		session.setHeadersToReplace("Cookie: absent");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: keep=1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: keep=1", modified.get(1));
	}

	@Test
	public void getModifiedHeadersReplacesOnlyNamedCookies() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: csrf=new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: session=old; csrf=old; theme=dark");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: session=old; csrf=new; theme=dark", modified.get(1));
	}

	@Test
	public void getModifiedHeadersRemovesCookiesByBareName() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: csrf");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: session=old; csrf=old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: session=old", modified.get(1));
	}

	@Test
	public void getModifiedHeadersMergesMultipleExistingCookieHeaders() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: c=new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1");
		lines.add("Cookie: c=3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: a=1; c=new", modified.get(1));
		assertEquals(2, modified.size());
	}

	@Test
	public void getModifiedHeadersMatchesCookieHeaderNamesCaseInsensitively() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("cookie: csrf=new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("COOKIE: session=old; csrf=old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: session=old; csrf=new", modified.get(1));
	}

	@Test
	public void getModifiedHeadersKeepsOriginalCookiesOrder() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: b=2\nCookie: a=1");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=old; c=3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: a=1; c=3", modified.get(1));
	}

	@Test
	public void getModifiedHeadersDropsDuplicateExistingCookies() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: a=5");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1; a=2; b=3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: a=5; b=3", modified.get(1));
	}

	@Test
	public void getModifiedHeadersRemovesOnlyCookieLine() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: a");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersIgnoresConfiguredRemovalWhenCookieDoesNotExist() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: a");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: b=2");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: b=2", modified.get(1));
	}

	@Test
	public void getModifiedHeadersKeepsExistingCookiesWhenCookieLineIsEmpty() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie:");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: a=1", modified.get(1));
	}

	@Test
	public void getModifiedHeadersKeepsTrailingSegmentsAndBareNamedSegments() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: a=2");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1; barecookie;");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: a=2; barecookie", modified.get(1));
	}

	@Test
	public void getModifiedHeadersKeepsNonCookieHeaders() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Cookie: other=1\nX-Custom: 2");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Custom: old");
		lines.add("Cookie: other=old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("X-Custom: 2", modified.get(1));
		assertEquals("Cookie: other=1", modified.get(2));
	}

	@Test
	public void getModifiedHeadersUsesInsertionPointValuesInCookieLines() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = token("mytoken", "abc", EnumSet.of(TokenLocation.BODY));
		tokens.add(token);
		Session session = new Session("s", "", false, "", false, false, null, false, tokens, new ArrayList<>(), null);
		session.setHeadersToReplace("Cookie: csrf=$$mytoken$$");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: csrf=x");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("Cookie: csrf=abc", modified.get(1));
	}

	@Test
	public void getModifiedHeadersReplacesInsertedHeader() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		String headersToReplace = "X-Test: $$mytoken$$";
		session.setHeadersToReplace(headersToReplace);

		Token token = token("mytoken", "abc", EnumSet.of(TokenLocation.BODY));
		// need the header to contain the insertion point for the token name
		// (the header "X-Test: $$mytoken$$" embeds "$$mytoken$$" -> replace with "abc")
		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: $$mytoken$$");

		// simulate: headerToReplace list comes from session; token must be visible to
		// getModifiedHeaders
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token);
		Session sessionWithToken = new Session("s", "", false, "", false, false, null, false, tokens, new ArrayList<>(),
				null);
		sessionWithToken.setHeadersToReplace("X-Test: $$mytoken$$");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, sessionWithToken);
		assertNotNull(modified);
		assertEquals("X-Test: abc", modified.get(1));
	}

	@Test
	public void getModifiedHeadersRemovesConfiguredHeadersByKey() {
		ArrayList<Token> tokens = new ArrayList<>();
		Session session = new Session("s", "", true, "X-Remove: x\r\nX-Other: y", false, false, null, false, tokens,
				new ArrayList<>(), null);
		session.setRemoveHeaders(true);

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Remove: 1");
		lines.add("X-Other: 2");
		lines.add("X-Keep: 3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("X-Keep: 3", modified.get(1));
	}

	@Test
	public void getModifiedHeadersSwitchesMethodToOptionsWhenCorsTested() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setTestCors(true);

		List<String> lines = new ArrayList<>();
		lines.add("GET /path HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("OPTIONS /path HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesTokenInPath() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/abc/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET /mytoken/abc123/xyz HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedRequestReplacesUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.parameters().stream()
				.anyMatch(p -> p.name().equals("token") && p.value().equals("new-value")));
		assertTrue(modified.toString().contains("new-value"));
	}

	@Test
	public void getModifiedRequestReplacesBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.BODY)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\ntoken=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=new-value"));
		assertFalse(modified.bodyToString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestReplacesAliasNamedParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("secret").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setAliases("real-name")
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 24\r\n\r\nreal-name=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("real-name=new-value"));
	}

	@Test
	public void getModifiedRequestWildcardReplacesAllParameters() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token wildcard = new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(true)
				.build();
		tokens.add(wildcard);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?token=old&other=other HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String query = modified.toString();
		assertTrue(query.contains("token=replaced"));
		assertTrue(query.contains("other=replaced"));
	}

	@Test
	public void getModifiedRequestRemovesParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("token").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).setIsRemove(true).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.toString().contains("token=old"));
		assertTrue(modified.toString().contains("other=1"));
	}

	@Test
	public void getModifiedRequestAddsMissingUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path?other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=new-value"));
		assertTrue(modified.toString().contains("other=1"));
	}

	@Test
	public void getModifiedRequestReplacesJsonBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"csrf\":\"old\",\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
		assertTrue(modified.bodyToString().contains("\"other\":"));
	}

	@Test
	public void getModifiedRequestRemovesJsonBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("csrf").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsRemove(true).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"csrf\":\"old\",\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.bodyToString().contains("\"csrf\""));
		assertTrue(modified.bodyToString().contains("\"other\""));
	}

	@Test
	public void getModifiedRequestAddsMissingJsonParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("\"csrf\":\"secret\""));
	}

	@Test
	public void getModifiedRequestAppliesMatchAndReplace() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("old", "new"));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /oldpath?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("newpath"));
		assertTrue(modified.toString().contains("token=new"));
	}

	@Test
	public void getModifiedRequestDoesNotMatchJsonWhenBodyIsNotJson() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new", EnumSet.of(TokenLocation.JSON)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\nnot a json body");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified); // unparseable JSON is logged and request is returned unchanged
		assertTrue(modified.toString().contains("not a json body"));
	}

	@Test
	public void getModifiedRequestReplacesJsonFieldWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());
		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"csrf\":null,\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("\"csrf\":\"secret\""));
		assertTrue(modified.bodyToString().contains("\"other\":\"x\""));
	}

	@Test
	public void getModifiedRequestRemovesJsonFieldWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("csrf").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsRemove(true).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());
		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"csrf\":null,\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.bodyToString().contains("\"csrf\""));
		assertTrue(modified.bodyToString().contains("\"other\""));
	}

	@Test
	public void getModifiedJsonRequestWritesLargeIntegerAsNumber() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token token = new TokenBuilder().setName("num").setValue("2147483648")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokens.add(token);
		Session session = makeSession("s", tokens, new ArrayList<>());
		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"num\":0}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertTrue(body.get("num").getAsJsonPrimitive().isNumber());
		assertEquals(2147483648L, body.get("num").getAsLong());
	}

	@Test
	public void getModifiedJsonRequestNumbersAndBooleansAndNull() {
		// int value
		Token intToken = new TokenBuilder().setName("num").setValue("42")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"num\":0}");
		ArrayList<Token> tokenList = new ArrayList<>();
		tokenList.add(intToken);
		Session session = makeSession("s", tokenList, new ArrayList<>());
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("42"));

		// boolean value
		Token boolToken = new TokenBuilder().setName("flag").setValue("true")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokenList = new ArrayList<>();
		tokenList.add(boolToken);
		session = makeSession("s", tokenList, new ArrayList<>());
		request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"flag\":false}");
		modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("true"));

		// null value
		Token nullToken = new TokenBuilder().setName("nullish").setValue("null")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build();
		tokenList = new ArrayList<>();
		tokenList.add(nullToken);
		session = makeSession("s", tokenList, new ArrayList<>());
		request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"nullish\":\"x\"}");
		modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("null"));
	}

	@Test
	public void tokenPriorityIncrementsOnReplace() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		TokenPriority priority = new TokenPriority();
		HttpRequest request = makeRequest("GET /path?token=old HTTP/1.1\r\n\r\n");
		RequestModifHelper.getModifiedRequest(request, session, priority);
		assertEquals(1, priority.getPriority());
	}

	@Test
	public void getModifiedHeadersKeepsAppendixWhenPathContainsQuery() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/abc/xyz?a=b HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/abc123/xyz?a=b HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesCaseSensitiveTokenInPath() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("MyToken").setValue("abc123")
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /MyToken/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /MyToken/abc123 HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesSemicolonSyntaxPathParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("mytoken", "abc", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /path;mytoken=old;next HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /path;mytoken=abc;next HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersDoesNotReplacePathTokenWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/xyz HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersLeavesHeaderAbsentForInsertionPointWithNullValue() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());
		session.setHeadersToReplace("X-Test: $$mytoken$$");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedHeadersReplacesDuplicateKeyHeadersDroppingSurplusLines() {
		ArrayList<Token> tokens = new ArrayList<>();
		Session session = makeSession("s", tokens, new ArrayList<>());
		session.setHeadersToReplace("X-Test: a\r\nX-Test: b");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("X-Test: a", modified.get(1));
	}

	@Test
	public void getModifiedHeadersReplacesEachDuplicateKeyOccurrenceInOrder() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("X-Test: a\nX-Test: b");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: old1");
		lines.add("X-Test: old2");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(3, modified.size());
		assertEquals("X-Test: a", modified.get(1));
		assertEquals("X-Test: b", modified.get(2));
	}

	@Test
	public void getModifiedRequestReplacesCaseInsensitiveUrlParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?TOKEN=old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("new-value"));
	}

	@Test
	public void getModifiedRequestDoesNotWildcardReplaceWhenNotStatic() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(false)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?token=old&other=other HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=old"));
		assertTrue(modified.toString().contains("other=other"));
	}

	@Test
	public void getModifiedRequestAddsMissingBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nother=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=new-value"));
	}

	@Test
	public void getModifiedRequestAddsMissingMultipartBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=----boundary\r\nContent-Length: 20\r\n\r\n--boundary\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token") || modified.toString().contains("token"));
	}

	@Test
	public void getModifiedRequestRemovesBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.BODY)).setIsUrlEncoded(false).setIsRemove(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\ntoken=old&other=1");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.bodyToString().contains("token=old"));
		assertTrue(modified.bodyToString().contains("other=1"));
	}

	@Test
	public void getModifiedJsonRequestLeavesRequestUnchangedWhenValueNullAndNotRemove() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
				.setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"csrf\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("csrf"));
	}

	@Test
	public void getModifiedJsonRequestRecursesIntoNestedObjects() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"wrapper\":{\"csrf\":\"old\"}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
		assertFalse(modified.bodyToString().contains("old"));
	}

	@Test
	public void getModifiedJsonRequestRecursesIntoArrayElements() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n[{\"csrf\":\"old\"}]");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
	}

	@Test
	public void getModifiedJsonRequestRecursesThroughArrayOfArrays() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n[[{\"csrf\":\"old\"}]]");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonArray body = JsonParser.parseString(modified.bodyToString()).getAsJsonArray();
		assertEquals("secret", body.get(0).getAsJsonArray().get(0).getAsJsonObject().get("csrf").getAsString());
	}

	@Test
	public void getModifiedJsonRequestMatchesCaseInsensitiveKey() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"CSRF\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("secret"));
	}

	@Test
	public void getModifiedJsonRequestDoesNotDuplicateTopLevelKeyWhenNestedPatchApplies() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"nested\":{\"csrf\":\"old\"}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertEquals("secret", body.getAsJsonObject("nested").get("csrf").getAsString());
		assertFalse(body.has("csrf"));
	}

	@Test
	public void getModifiedJsonRequestArrayRootPatchesNestedElement() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n[{\"csrf\":\"old\"}]");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonArray body = JsonParser.parseString(modified.bodyToString()).getAsJsonArray();
		assertEquals("secret", body.get(0).getAsJsonObject().get("csrf").getAsString());
	}

	@Test
	public void getModifiedJsonRequestSameLevelMatchWithAddIfNotExistsDoesNotDuplicateKey() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"csrf\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertEquals("secret", body.get("csrf").getAsString());
		assertEquals(1, body.size());
	}

	@Test
	public void getModifiedJsonRequestRemovesNestedTokenWithoutCrashing() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(
				new TokenBuilder().setName("csrf").setIsRemove(true).setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
						.setIsUrlEncoded(false).setIsAddIfNotExists(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"nested\":{\"csrf\":\"old\"}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertFalse(body.getAsJsonObject("nested").has("csrf"));
		assertFalse(body.has("csrf"));
	}

	@Test
	public void getModifiedJsonRequestLeavesPrimitiveBodyUnchanged() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n42");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("42"));
	}

	@Test
	public void getModifiedJsonRequestHandlesArrayBodyWithPrimitiveElements() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n[42, \"a\"]");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonArray body = JsonParser.parseString(modified.bodyToString()).getAsJsonArray();
		assertEquals(2, body.size());
		assertEquals(42, body.get(0).getAsInt());
		assertEquals("a", body.get(1).getAsString());
	}

	@Test
	public void getModifiedRequestAppliesRegexMatchAndReplace() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("token-(\\d+)", "token-$1-x", true));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /path?token-123&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token-123-x"));
	}

	@Test
	public void getModifiedRequestWithInvalidRegexFallsBackToStringMatch() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("([invalid", "x", true));
		macros.add(new MatchAndReplace("old", "new", false));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("new"));
	}

	@Test
	public void getModifiedRequestReplacesLongCookieValue() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=short; other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("session=" + longValue));
		assertTrue(cookieHeader.contains("other=1"));
		assertFalse(cookieHeader.contains("session=short"));
	}

	@Test
	public void getModifiedRequestReplacesLongCookieWithoutTouchingPrefixSiblings() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("sess").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: sessid=keep; sess=short\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("sessid=keep"));
		assertTrue(cookieHeader.contains("sess=" + longValue));
		assertFalse(cookieHeader.contains("sessid=" + longValue));
	}

	@Test
	public void getModifiedJsonRequestRemoveWithAddIfNotExistsLeavesAbsentFieldAlone() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
				.setIsRemove(true).setIsUrlEncoded(false).setIsAddIfNotExists(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"other\":\"x\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("\"other\""));
		assertFalse(modified.bodyToString().contains("\"csrf\""));
	}

	@Test
	public void getModifiedRequestWildcardRemoveWithNullValueDoesNotCrash() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("*").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.URL))
				.setIsRemove(true).setIsStaticValue(true).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestRemovesCookie() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsRemove(true).setIsUrlEncoded(false)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=abc; other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertFalse(cookieHeader.contains("session="));
		assertTrue(cookieHeader.contains("other=1"));
	}

	@Test
	public void getModifiedRequestRemovesSoleCookieAndDropsCookieHeader() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(null)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsRemove(true).setIsUrlEncoded(false)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=abc\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertNull(modified.headerValue("Cookie"));
		assertFalse(modified.toString().contains("Cookie:"));
	}

	@Test
	public void getModifiedRequestReplacesCookieInEveryCookieHeader() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"GET /path HTTP/1.1\r\nCookie: session=short; other=1\r\nCookie: session=short2; second=2\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.toString().contains("session=short"));
		assertFalse(modified.toString().contains("session=short2"));
		assertTrue(modified.toString().contains("other=1"));
		assertTrue(modified.toString().contains("second=2"));
	}

	@Test
	public void getModifiedRequestReplacesLongCookieValueWhenNotFirst() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: other=1; session=short\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("other=1; session=" + longValue));
	}

	@Test
	public void getModifiedRequestAddsMissingCookieWithAliasMatch() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).setAliases("real-name")
				.setIsAddIfNotExists(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: real-name=abc\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("real-name=abc"));
		assertTrue(cookieHeader.contains("session=" + longValue));
	}

	@Test
	public void getModifiedRequestAppliesNonRegexMatchAndReplaceWithoutHang() {
		// match == replace used to loop forever
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("old", "old"));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /oldpath?token=old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("oldpath"));
	}

	@Test
	public void getModifiedRequestReplacesAllNonOverlappingOccurrences() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("aa", "b"));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /aaaa HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		// non-overlapping left-to-right: aa aa -> b b
		assertTrue(modified.toString().contains("/bb"));
	}

	@Test
	public void getModifiedRequestReplacementContainingMatchTerminates() {
		// replacement contains the match - a naive loop would iterate forever
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("aa", "aaa"));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /aa HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("/aaa"));
	}

	@Test
	public void getModifiedRequestDeletesMatchWithEmptyReplacement() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("remove-me", ""));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /remove-me?a=remove-me HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertFalse(modified.toString().contains("remove-me"));
		assertTrue(modified.toString().contains("a="));
	}

	@Test
	public void getModifiedRequestSkipsEmptyMatch() {
		ArrayList<MatchAndReplace> macros = new ArrayList<>();
		macros.add(new MatchAndReplace("", "x"));
		Session session = makeSession("s", new ArrayList<>(), macros);

		HttpRequest request = makeRequest("GET /keep HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("keep"));
	}

	@Test
	public void getModifiedHeadersLeavesPathUnchangedForRemoveToken() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue("abc")
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false).setIsRemove(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/xyz HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesCaseInsensitiveTokenInPath() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue("abc123")
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /MYTOKEN/abc/xyz HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /MYTOKEN/abc123/xyz HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesPathTokenWithAppendixWithoutDelimiter() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/abc?a=b HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/abc123?a=b HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesPathTokenSegmentWithNoAppendix() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("mytoken", "abc123", EnumSet.of(TokenLocation.PATH)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /mytoken/abc HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /mytoken/abc123 HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersReplacesSemicolonSyntaxCaseInsensitiveToken() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("mytoken").setValue("abc")
				.setTokenLocationSet(EnumSet.of(TokenLocation.PATH)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		List<String> lines = new ArrayList<>();
		lines.add("GET /path;mytoken=old HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("GET /path;mytoken=abc HTTP/1.1", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersKeepsFirstLineWithoutSpaceForCorsRequest() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setTestCors(true);

		List<String> lines = new ArrayList<>();
		lines.add("OPTIONS");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("OPTIONS", modified.getFirst());
	}

	@Test
	public void getModifiedHeadersIgnoresHeaderWithoutInsertionPoint() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("zzz", "abc", EnumSet.of(TokenLocation.BODY)));
		Session session = makeSession("s", tokens, new ArrayList<>());
		session.setHeadersToReplace("Cookie: a=1");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
	}

	@Test
	public void getModifiedRequestSkipsNullValueToken() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.URL))
				.setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?token=old&other=1 HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestWildcardReplacesBodyParameter() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token wildcard = new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(true)
				.build();
		tokens.add(wildcard);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\ntoken=old&other=other");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=replaced"));
		assertTrue(modified.bodyToString().contains("other=replaced"));
	}

	@Test
	public void getModifiedRequestWildcardLeavesCookieUntouched() {
		ArrayList<Token> tokens = new ArrayList<>();
		Token wildcard = new TokenBuilder().setName("*").setValue("replaced")
				.setTokenLocationSet(EnumSet.allOf(TokenLocation.class)).setIsUrlEncoded(false).setIsStaticValue(true)
				.build();
		tokens.add(wildcard);
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=short\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("session=short"));
	}

	@Test
	public void getModifiedRequestReplacesParameterByUrlEncodedName() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session cookie").setValue("replaced")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?session%2Bcookie=old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("session%2Bcookie=replaced"));
	}

	@Test
	public void getModifiedRequestIgnoresUrlTokenForUrlParameterWithoutUrlLocation() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.BODY)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /?token=old HTTP/1.1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestIgnoresCookieTokenForCookieParameterWithoutCookieLocation() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("session", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=short\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.headerValue("Cookie").contains("session=short"));
	}

	@Test
	public void getModifiedRequestIgnoresBodyTokenForBodyParameterWithoutBodyLocation() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("token", "new-value", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\ntoken=old");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("token=old"));
	}

	@Test
	public void getModifiedRequestIgnoresJsonTokenForJsonParameterWithoutJsonLocation() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token("csrf", "secret", EnumSet.of(TokenLocation.URL)));
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"csrf\":\"old\"}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertEquals("{\"csrf\":\"old\"}", modified.bodyToString().trim());
	}

	@Test
	public void getModifiedRequestReplacesShortCookieValue() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session=short; other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("session=new-value"));
		assertTrue(cookieHeader.contains("other=1"));
	}

	@Test
	public void getModifiedRequestReplacesCookieByUrlEncodedName() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session cookie").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: session+cookie=short; other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("session cookie=" + longValue));
		assertTrue(cookieHeader.contains("other=1"));
	}

	@Test
	public void getModifiedRequestReplacesCookieCaseInsensitiveName() {
		String longValue = "v".repeat(500);
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("session").setValue(longValue)
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false)
				.setIsCaseSensitiveTokenName(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: Session=short; other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("session=" + longValue));
		assertTrue(cookieHeader.contains("other=1"));
	}

	@Test
	public void getModifiedRequestAddsMissingUrlParameterOnUnknownContentType() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("token").setValue("new-value")
				.setTokenLocationSet(EnumSet.of(TokenLocation.URL)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /page HTTP/1.1\r\nContent-Type: text/html\r\n\r\nbody");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.toString().contains("token=new-value"));
	}

	@Test
	public void getModifiedRequestAddsMissingCookieToExistingHeader() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("newcookie").setValue("v")
				.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("GET /path HTTP/1.1\r\nCookie: other=1\r\n\r\n");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		String cookieHeader = modified.headerValue("Cookie");
		assertNotNull(cookieHeader);
		assertTrue(cookieHeader.contains("other=1"));
		assertTrue(cookieHeader.contains("newcookie=v"));
	}

	@Test
	public void getModifiedRequestLeavesJsonPrimitiveBodyUnchangedWithoutAddIfNotExists() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n42");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		assertTrue(modified.bodyToString().contains("42"));
		assertFalse(modified.bodyToString().contains("csrf"));
	}

	@Test
	public void getModifiedJsonRequestRecursesIntoArrayValueInsideObject() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).setIsAddIfNotExists(true)
				.build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n{\"items\":[{\"csrf\":\"old\"}]}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertEquals("secret", body.getAsJsonArray("items").get(0).getAsJsonObject().get("csrf").getAsString());
	}

	@Test
	public void getModifiedJsonRequestKeepsUntouchedArrayValueInObject() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest(
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"items\":[1,2]}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertEquals(1, body.getAsJsonArray("items").get(0).getAsInt());
		assertEquals(2, body.getAsJsonArray("items").get(1).getAsInt());
	}

	@Test
	public void unauthRemovesUnseenCsrfHeaderAndCookie() {
		Session session = makeSession("unauth", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("Authorization:\nCookie: refreshToken");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Authorization: Bearer token");
		lines.add("X-Secret-CSRF: secret");
		lines.add("Cookie: session=keep; XSRF_TOKEN=secret; refreshToken=old; theme=dark");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("Cookie: session=keep; theme=dark", modified.get(1));
	}

	@Test
	public void manualUnauthSkipsReplayTimeCsrfAdjustment() {
		Session session = makeSession("unauth", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("Authorization:\nCookie: refreshToken");
		session.setManualOverride(true);

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Authorization: Bearer token");
		lines.add("X-Secret-CSRF: secret");
		lines.add("Cookie: session=keep; XSRF_TOKEN=secret; refreshToken=old; theme=dark");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		// Only the configured headers are removed; unseen CSRF entries stay untouched
		assertEquals(3, modified.size());
		assertEquals("X-Secret-CSRF: secret", modified.get(1));
		assertEquals("Cookie: session=keep; XSRF_TOKEN=secret; theme=dark", modified.get(2));
	}

	@Test
	public void manualInvalidSkipsReplayTimeCsrfAdjustment() {
		Session session = makeSession("invalid", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Authorization: Bearer X\nCookie: refreshToken=X");
		session.setManualOverride(true);

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Authorization: Bearer token");
		lines.add("X-Custom-CSRF: secret");
		lines.add("Cookie: session=keep; xsrf=secret; refreshToken=old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(4, modified.size());
		assertEquals("X-Custom-CSRF: secret", modified.get(2));
		assertEquals("Cookie: session=keep; xsrf=secret; refreshToken=X", modified.get(3));
	}

	@Test
	public void headersToRemoveRemovesOnlyNamedCookies() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("X-Auth:\nCookie: SessionCookie\nCookie: csrfCookie=ignored");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Auth: token");
		lines.add("cookie: sessionCookie=abc; theme=dark; csrfCookie=xyz");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("Cookie: theme=dark", modified.get(1));
	}

	@Test
	public void headersToRemoveSemicolonCookieListRemovesOnlyNamedCookies() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("Cookie: a; b");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1; keep=yes; b=2");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("Cookie: keep=yes", modified.get(1));
	}

	@Test
	public void headersToRemoveRemovingAllNamedCookiesDropsCookieHeader() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("Cookie: a\nCookie: b");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Cookie: a=1; b=2");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(1, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
	}

	@Test
	public void headersToRemoveBareCookieLineRemovesWholeCookieHeader() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setRemoveHeaders(true);
		session.setHeadersToRemove("Cookie:");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Other: keep");
		lines.add("Cookie: a=1; b=2");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("GET / HTTP/1.1", modified.get(0));
		assertEquals("X-Other: keep", modified.get(1));
	}

	@Test
	public void invalidReplacesUnseenCsrfHeaderAndCookieWithX() {
		Session session = makeSession("invalid", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Authorization: Bearer X\nCookie: refreshToken=X");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Authorization: Bearer token");
		lines.add("X-Custom-CSRF: secret");
		lines.add("Cookie: session=keep; xsrf=secret; refreshToken=old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(4, modified.size());
		assertEquals("Authorization: Bearer X", modified.get(1));
		assertEquals("X-Custom-CSRF: X", modified.get(2));
		assertEquals("Cookie: session=keep; xsrf=X; refreshToken=X", modified.get(3));
	}

	@Test
	public void csrfAdjustmentDoesNotApplyToCustomSessions() {
		Session session = makeSession("custom", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Authorization: X");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("Authorization: Bearer token");
		lines.add("X-Custom-CSRF: secret");
		lines.add("Cookie: xsrf=secret");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals("X-Custom-CSRF: secret", modified.get(2));
		assertEquals("Cookie: xsrf=secret", modified.get(3));
	}

	@Test
	public void getModifiedHeadersReplacesHeaderCaseInsensitively() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("Authorization: Bearer new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("authorization: Bearer old");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("Authorization: Bearer new", modified.get(1));
	}

	@Test
	public void getModifiedHeadersRemovesConfiguredHeadersCaseInsensitively() {
		ArrayList<Token> tokens = new ArrayList<>();
		Session session = new Session("s", "", true, "x-remove: x", false, false, null, false, tokens,
				new ArrayList<>(), null);
		session.setRemoveHeaders(true);

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Remove: 1");
		lines.add("X-Keep: 3");

		List<String> modified = RequestModifHelper.getModifiedHeaders(lines, session);
		assertEquals(2, modified.size());
		assertEquals("X-Keep: 3", modified.get(1));
	}

	@Test
	public void getModifiedHeadersDoesNotMutateInputList() {
		Session session = makeSession("s", new ArrayList<>(), new ArrayList<>());
		session.setHeadersToReplace("X-Test: new");

		List<String> lines = new ArrayList<>();
		lines.add("GET / HTTP/1.1");
		lines.add("X-Test: old");
		List<String> snapshot = new ArrayList<>(lines);

		RequestModifHelper.getModifiedHeaders(lines, session);

		assertEquals(snapshot, lines);
	}

	@Test
	public void getModifiedRequestReplacesEveryDuplicateJsonKey() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("secret")
				.setTokenLocationSet(EnumSet.of(TokenLocation.JSON)).setIsUrlEncoded(false).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
				+ "{\"csrf\":\"old\",\"nested\":{\"csrf\":\"old\"}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertEquals("secret", body.get("csrf").getAsString());
		assertEquals("secret", body.getAsJsonObject("nested").get("csrf").getAsString());
	}

	@Test
	public void getModifiedRequestRemovesEveryDuplicateJsonKey() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue(null).setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
				.setIsUrlEncoded(false).setIsRemove(true).build());
		Session session = makeSession("s", tokens, new ArrayList<>());

		HttpRequest request = makeRequest("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
				+ "{\"csrf\":\"old\",\"nested\":{\"csrf\":\"old\",\"keep\":1}}");
		HttpRequest modified = RequestModifHelper.getModifiedRequest(request, session, new TokenPriority());
		assertNotNull(modified);
		JsonObject body = JsonParser.parseString(modified.bodyToString()).getAsJsonObject();
		assertFalse(body.has("csrf"));
		assertFalse(body.getAsJsonObject("nested").has("csrf"));
		assertEquals(1, body.getAsJsonObject("nested").get("keep").getAsInt());
	}

}
