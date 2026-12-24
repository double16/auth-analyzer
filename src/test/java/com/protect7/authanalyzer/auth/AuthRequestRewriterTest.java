package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

public class AuthRequestRewriterTest extends AbstractTest {

	private static HttpRequest request(String raw) {
		return HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true), raw);
	}

	private static AuthMaterial material(LocatedToken auth, LocatedToken refresh, LocatedToken csrfHeader,
			LocatedToken csrfCookie) {
		return new AuthMaterial("alice", auth, refresh, csrfHeader, csrfCookie, null);
	}

	@Test
	public void nullInputsReturnRequestUnchanged() {
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertNull(AuthRequestRewriter.apply(null,
				material(LocatedToken.header("Authorization", "a", true), null, null, null)));
		assertSame(request, AuthRequestRewriter.apply(request, null));
	}

	@Test
	public void bearerHeaderReplacedAndAbsentHeaderLeftAbsent() {
		HttpRequest withOld = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer old\r\n\r\n");
		AuthMaterial bearer = material(LocatedToken.header("Authorization", "new", true), null, null, null);
		assertEquals("Bearer new", AuthRequestRewriter.apply(withOld, bearer).headerValue("Authorization"));
		HttpRequest bare = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		AuthMaterial plain = material(LocatedToken.header("X-Token", "tok", false), null, null, null);
		assertNull(AuthRequestRewriter.apply(bare, plain).headerValue("X-Token"));
	}

	@Test
	public void absentAuthRefreshAndCsrfMaterialIsLeftAbsent() {
		HttpRequest bare = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		AuthMaterial mat = material(LocatedToken.header("Authorization", "a", true),
				LocatedToken.cookie("refreshToken", "fresh"), LocatedToken.header("X-CSRF-Token", "c1", false),
				LocatedToken.cookie("csrf", "c1"));
		HttpRequest rewritten = AuthRequestRewriter.apply(bare, mat);
		assertNull(rewritten.headerValue("Authorization"));
		assertNull(rewritten.headerValue("X-CSRF-Token"));
		assertNull(rewritten.headerValue("Cookie"));
	}

	@Test
	public void presentRefreshAndCsrfMaterialIsReplaced() {
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nX-CSRF-Token: old\r\n"
				+ "Cookie: refreshToken=old; csrf=old\r\n\r\n");
		AuthMaterial mat = material(LocatedToken.header("Authorization", "a", true),
				LocatedToken.cookie("refreshToken", "fresh"), LocatedToken.header("X-CSRF-Token", "c1", false),
				LocatedToken.cookie("csrf", "c1"));
		HttpRequest rewritten = AuthRequestRewriter.apply(request, mat);
		assertEquals("c1", rewritten.headerValue("X-CSRF-Token"));
		assertTrue(rewritten.headerValue("Cookie").contains("refreshToken=fresh"));
		assertTrue(rewritten.headerValue("Cookie").contains("csrf=c1"));
		assertTrue(!rewritten.headerValue("Cookie").contains("old"));
	}

	@Test
	public void cookieTokensMergePreservingUnrelatedCookies() {
		HttpRequest request = request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: keep=1; refreshToken=old\r\n\r\n");
		AuthMaterial mat = material(LocatedToken.header("Authorization", "a", true),
				LocatedToken.cookie("refreshToken", "fresh"), null, LocatedToken.cookie("csrf", "c1"));
		String cookie = AuthRequestRewriter.apply(request, mat).headerValue("Cookie");
		assertNotNull(cookie);
		assertTrue(cookie.contains("keep=1"));
		assertTrue(cookie.contains("refreshToken=fresh"));
		// csrf was absent and must not be added
		assertTrue(!cookie.contains("csrf"));
		assertTrue(!cookie.contains("old"));
	}

	@Test
	public void cookieMergeHandlesMalformedPairsAndDuplicateNames() {
		HttpRequest request = request(
				"GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: =bad; dup=1; dup=2; bare\r\n\r\n");
		String cookie = AuthRequestRewriter.apply(request, material(LocatedToken.header("Authorization", "a", true),
				LocatedToken.cookie("dup", "new"), null, null)).headerValue("Cookie");
		assertEquals("dup=new", cookie);
	}

	@Test
	public void applyCookieWithNoExistingCookiesLeavesRequestUnchanged() {
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n");
		assertSame(request, AuthRequestRewriter.applyCookie(request, "session", "s1"));
		assertNull(AuthRequestRewriter.applyCookie(request, "session", "s1").headerValue("Cookie"));
	}
	@Test
	public void additionalTokensReplacedOnlyWhenPresent() {
		HttpRequest request = request("GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer old\r\n"
				+ "X-Device-Token: Bearer old-device\r\nCookie: refreshToken=old; deviceCookie=old-device\r\n\r\n");
		AuthMaterial mat = new AuthMaterial("alice", LocatedToken.header("Authorization", "new", true),
				LocatedToken.cookie("refreshToken", "fresh"), null, null, null, null, null, null, null, null,
				java.util.List.of(LocatedToken.header("X-Device-Token", "new-device", true),
						LocatedToken.cookie("deviceCookie", "new-device-cookie"),
						LocatedToken.header("X-Absent", "absent", false)));
		HttpRequest rewritten = AuthRequestRewriter.apply(request, mat);
		assertEquals("Bearer new-device", rewritten.headerValue("X-Device-Token"));
		assertTrue(rewritten.headerValue("Cookie").contains("deviceCookie=new-device-cookie"));
		assertNull(rewritten.headerValue("X-Absent"));
	}

}
