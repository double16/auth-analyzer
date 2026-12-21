package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class JwtAuthFlowProviderTest extends AbstractTest {

	private static final String HOST = "example.com";

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static HttpRequestResponse message(String rawRequestHeaders) {
		HttpService service = HttpService.httpService(HOST, 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: " + HOST + "\r\n" + rawRequestHeaders + "\r\n\r\n");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static AuthMaterialConfig config(List<AuthMaterialConfig.HeaderSource> headers,
			List<AuthMaterialConfig.CookieSource> cookies) {
		return new AuthMaterialConfig(java.util.Optional.of("username"), headers, cookies);
	}

	@Test
	public void extractsAuthCsrfHeaderCsrfCookieAndRefreshFromRequest() {
		String auth = jwt("{\"username\":\"alice\"}");
		String refresh = jwt("{\"typ\":\"refresh\",\"sub\":\"alice\"}");
		HttpRequestResponse message = message("Authorization: Bearer " + auth + "\r\n"
				+ "X-CSRF-Token: csrf-token-123\r\nCookie: refreshToken=" + refresh + "; xsrf=cookie-csrf-456");
		var material = new JwtAuthFlowProvider().extractSession(message);
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
		assertEquals(LocatedToken.Kind.HEADER, material.get().getAuthLocatedToken().kind());
		assertEquals("Authorization", material.get().getAuthLocatedToken().name());
		assertTrue(material.get().getAuthLocatedToken().bearerExpected());
		assertEquals("csrf-token-123", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("cookie-csrf-456", material.get().getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
		assertEquals("refreshToken", material.get().getRefreshLocatedToken().map(LocatedToken::name).orElse(null));
		assertEquals("csrf-token-123", material.get().getCsrfToken().orElse(null));
	}

	@Test
	public void csrfAndRefreshAreOptional() {
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"username\":\"gina\"}")));
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfHeaderToken().isPresent());
		assertFalse(material.get().getCsrfCookieToken().isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void responseMaterialIsIgnored() {
		HttpService service = HttpService.httpService(HOST, 443, true);
		HttpRequest request = HttpRequest.httpRequest(service, "GET /protected HTTP/1.1\r\nHost: " + HOST
				+ "\r\nAuthorization: Bearer " + jwt("{\"username\":\"alice\"}") + "\r\n\r\n");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nX-CSRF-Token: resp-csrf\r\n" + "Set-Cookie: refreshToken="
						+ jwt("{\"typ\":\"refresh\"}") + "; Path=/\r\n\r\n{\"refreshToken\":\"x\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(HttpRequestResponse.httpRequestResponse(request, response));
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfHeaderToken().isPresent());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void handlesCustomUsernameClaim() {
		assertTrue(new JwtAuthFlowProvider("sub")
				.extractSession(message("Authorization: Bearer " + jwt("{\"sub\":\"carol\"}"))).isPresent());
		assertFalse(new JwtAuthFlowProvider("username")
				.extractSession(message("Authorization: Bearer " + jwt("{\"sub\":\"carol\"}"))).isPresent());
	}

	@Test
	public void rejectsJwtWithMissingOrNonPrimitiveClaim() {
		assertFalse(new JwtAuthFlowProvider("username")
				.extractSession(message("Authorization: Bearer " + jwt("{\"sub\":\"dave\"}"))).isPresent());
		assertFalse(new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"foo\":\"bar\"}"))).isPresent());
		assertFalse(new JwtAuthFlowProvider("username")
				.extractSession(message("Authorization: Bearer " + jwt("{\"username\":{\"nested\":\"object\"}}")))
				.isPresent());
		assertFalse(new JwtAuthFlowProvider("username")
				.extractSession(message("Authorization: Bearer " + jwt("{\"username\":null}"))).isPresent());
	}

	@Test
	public void acceptsLowerCaseSchemeAndHeaderName() {
		var material = new JwtAuthFlowProvider()
				.extractSession(message("authorization: bearer " + jwt("{\"username\":\"erin\"}")));
		assertTrue(material.isPresent());
	}

	@Test
	public void rejectsNonBearerAuthorizationWhenBearerExpected() {
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Authorization: Basic abc123")).isPresent());
	}

	@Test
	public void rejectsUnparseableJwt() {
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer not-a-jwt")).isPresent());
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer "
				+ b64url("{\"alg\":\"HS256\"}") + "." + b64url("not json") + "." + b64url("sig"))).isPresent());
		assertFalse(new JwtAuthFlowProvider().extractSession(message(
				"Authorization: Bearer " + b64url("{\"alg\":\"HS256\"}") + "." + "@@invalid%%" + "." + b64url("sig")))
				.isPresent());
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + b64url("[1,2]") + "."
				+ b64url("{\"username\":\"x\"}") + "." + b64url("sig"))).isPresent());
	}

	@Test
	public void extractsFromCustomHeaderWithoutBearer() {
		String token = jwt("{\"username\":\"alice\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(new AuthMaterialConfig.HeaderSource("X-Auth-Token", false)), List.of()));
		var material = provider.extractSession(message("X-Auth-Token: " + token));
		assertTrue(material.isPresent());
		assertEquals(token, material.get().getAuthToken());
		assertFalse(material.get().getAuthLocatedToken().bearerExpected());
	}

	@Test
	public void unflaggedBearerPrefixIsNotStripped() {
		String token = jwt("{\"username\":\"alice\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(new AuthMaterialConfig.HeaderSource("X-Auth-Token", false)), List.of()));
		assertFalse(provider.extractSession(message("X-Auth-Token: Bearer " + token)).isPresent());
	}

	@Test
	public void extractsAuthFromCookieOnlyConfig() {
		String token = jwt("{\"username\":\"cookie-user\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(), List.of(new AuthMaterialConfig.CookieSource("session"))));
		var material = provider.extractSession(message("Cookie: session=" + token));
		assertTrue(material.isPresent());
		assertEquals("cookie-user", material.get().getUsername());
		assertEquals(LocatedToken.Kind.COOKIE, material.get().getAuthLocatedToken().kind());
		assertEquals("session", material.get().getAuthLocatedToken().name());
	}

	@Test
	public void refreshDetectedByCookieNameWithoutTypeClaim() {
		String auth = jwt("{\"username\":\"alice\"}");
		String refresh = jwt("{\"sub\":\"alice\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + auth + "\r\nCookie: refreshToken=" + refresh));
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshDetectedByTypeClaimInOtherCookie() {
		String auth = jwt("{\"username\":\"alice\"}");
		String refresh = jwt("{\"typ\":\"refresh\",\"username\":\"alice\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(new AuthMaterialConfig.HeaderSource("Authorization", true)),
						List.of(new AuthMaterialConfig.CookieSource("session"))));
		var material = provider
				.extractSession(message("Authorization: Bearer " + auth + "\r\nCookie: session=" + refresh));
		assertTrue(material.isPresent());
		assertEquals(auth, material.get().getAuthToken());
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void strayJwtInUnconfiguredOrNonUsernameHeaderIsIgnored() {
		String stray = jwt("{\"username\":\"stray-user\",\"v\":\"stray\"}");
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(message("X-Unconfigured: " + stray + "\r\nAuthorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
	}

	@Test
	public void firstAuthEligibleCandidateInConfigOrderWins() {
		String first = jwt("{\"username\":\"first\"}");
		String second = jwt("{\"username\":\"second\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(new AuthMaterialConfig.HeaderSource("X-First", false),
						new AuthMaterialConfig.HeaderSource("X-Second", false)), List.of()));
		var material = provider.extractSession(message("X-Second: " + second + "\r\nX-First: " + first));
		assertEquals("first", material.get().getUsername());
	}

	@Test
	public void csrfCookieOnlyAndCaseInsensitive() {
		var material = new JwtAuthFlowProvider().extractSession(message(
				"Authorization: Bearer " + jwt("{\"username\":\"erin\"}") + "\r\nCookie: XSRF_TOKEN=cookie-csrf"));
		assertFalse(material.get().getCsrfHeaderToken().isPresent());
		assertEquals("cookie-csrf", material.get().getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertEquals("cookie-csrf", material.get().getCsrfToken().orElse(null));
	}

	@Test
	public void csrfHeaderCaseInsensitiveAndNonMatchingIgnored() {
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer "
				+ jwt("{\"username\":\"fred\"}") + "\r\nX-CSRF-TOKEN: csrf-value\r\n" + "X-Other: no"));
		assertEquals("csrf-value", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertFalse(material.get().getCsrfCookieToken().isPresent());
	}

	@Test
	public void csrfSearchSkipsConfiguredSourceNames() {
		String token = jwt("{\"username\":\"alice\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(new AuthMaterialConfig.HeaderSource("X-CSRF-Auth", false)), List.of()));
		var material = provider.extractSession(message("X-CSRF-Auth: " + token));
		assertTrue(material.isPresent());
		assertFalse(material.get().getCsrfHeaderToken().isPresent());
	}

	@Test
	public void cookieParsingHandlesQuotedValuesAndCaseInsensitiveName() {
		String token = jwt("{\"username\":\"hank\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(
				config(List.of(), List.of(new AuthMaterialConfig.CookieSource("Session"))));
		var material = provider.extractSession(message("Cookie: \"Session\"=\"" + token + "\""));
		assertTrue(material.isPresent());
		assertEquals(token, material.get().getAuthToken());
	}

	@Test
	public void exposesConfigAndCsrfFragments() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		assertEquals(List.of("Authorization"), provider.config().headerSourceNames());
		assertEquals(List.of("refreshToken"), provider.config().cookieSourceNames());
		assertEquals(List.of("CSRF", "XSRF"), provider.csrfNameFragments());
		assertNull(new JwtAuthFlowProvider().extractSession(null).orElse(null));
	}

	@Test
	public void rejectsBlankClaimAndNullConfig() {
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider("  "));
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider((String) null));
		assertThrows(IllegalArgumentException.class, () -> new JwtAuthFlowProvider((AuthMaterialConfig) null));
	}

	@Test
	public void nameIsJwtStyle() {
		assertEquals("JWT-style", new JwtAuthFlowProvider().name());
	}

	@Test
	public void rejectsBlankUsernameClaimValue() {
		assertFalse(new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"username\":\" \"}"))).isPresent());
	}

	@Test
	public void rejectsTokenWithEmptyPayloadSegment() {
		String token = b64url("{\"alg\":\"HS256\"}") + ".." + b64url("sig");
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + token)).isPresent());
	}

	@Test
	public void cookieParsingSkipsMalformedSegmentsAndEmptyValues() {
		String token = jwt("{\"username\":\"alice\"}");
		String refresh = jwt("{\"typ\":\"refresh\"}");
		var material = new JwtAuthFlowProvider().extractSession(message(
				"Authorization: Bearer " + token + "\r\nCookie: stray; a=b; refreshToken=; refreshToken=" + refresh));
		assertTrue(material.isPresent());
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void csrfHeaderWithEmptyValueIsSkippedForLaterMatch() {
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer "
				+ jwt("{\"username\":\"alice\"}") + "\r\nX-CSRF-Token: \r\n" + "X-CSRF-Token: real-csrf"));
		assertTrue(material.isPresent());
		assertEquals("real-csrf", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void discoversUserIdClaimAndFreezesIt() {
		AtomicInteger discoveries = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		provider.setDiscoveryListener(claim -> {
			assertEquals("user_id", claim);
			discoveries.incrementAndGet();
		});
		var first = provider.extractSession(message("Authorization: Bearer " + jwt("{\"user_id\":\"42\"}")));
		assertTrue(first.isPresent());
		assertEquals("42", first.get().getUsername());
		assertEquals(java.util.Optional.of("user_id"), provider.discoveredClaim());
		// Frozen: a later token carrying only a lower-priority claim yields no session
		assertFalse(provider.extractSession(message("Authorization: Bearer " + jwt("{\"sub\":\"99\"}"))).isPresent());
		assertTrue(
				provider.extractSession(message("Authorization: Bearer " + jwt("{\"user_id\":\"43\"}"))).isPresent());
		assertEquals(1, discoveries.get());
	}

	@Test
	public void discoveryRespectsPriorityOrder() {
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"sub\":\"s1\",\"user\":\"u1\"}")));
		assertTrue(material.isPresent());
		assertEquals("u1", material.get().getUsername());
		var loginFirst = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"email\":\"e1\",\"login\":\"l1\"}")));
		assertEquals("l1", loginFirst.get().getUsername());
	}

	@Test
	public void discoveryIsCaseInsensitiveAndAcceptsNumericValues() {
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"UserName\":\"CaseUser\"}")));
		assertEquals("CaseUser", material.get().getUsername());
		var numeric = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"userId\":123}")));
		assertEquals("123", numeric.get().getUsername());
	}

	@Test
	public void discoverySkipsNonPrimitivePriorityClaim() {
		var material = new JwtAuthFlowProvider().extractSession(
				message("Authorization: Bearer " + jwt("{\"user_id\":{\"nested\":1},\"sub\":\"fallback\"}")));
		assertTrue(material.isPresent());
		assertEquals("fallback", material.get().getUsername());
	}

	@Test
	public void refreshSignalledCandidateDoesNotDriveDiscovery() {
		String refresh = jwt("{\"typ\":\"refresh\",\"username\":\"refresh-user\"}");
		String auth = jwt("{\"user_id\":\"7\"}");
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(new AuthMaterialConfig(java.util.Optional.empty(),
				List.of(new AuthMaterialConfig.HeaderSource("X-Refresh", false),
						new AuthMaterialConfig.HeaderSource("Authorization", true)),
				List.of()));
		var material = provider.extractSession(message("X-Refresh: " + refresh + "\r\nAuthorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("7", material.get().getUsername());
		assertEquals(java.util.Optional.of("user_id"), provider.discoveredClaim());
	}

	@Test
	public void explicitClaimNeverDiscovers() {
		AtomicInteger discoveries = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider("sub");
		provider.setDiscoveryListener(claim -> discoveries.incrementAndGet());
		assertTrue(provider.extractSession(message("Authorization: Bearer " + jwt("{\"user_id\":\"1\",\"sub\":\"s\"}")))
				.isPresent());
		assertFalse(provider.discoveredClaim().isPresent());
		assertEquals(0, discoveries.get());
	}

	@Test
	public void explicitClaimMatchesCaseInsensitively() {
		assertTrue(new JwtAuthFlowProvider("username")
				.extractSession(message("Authorization: Bearer " + jwt("{\"UserName\":\"CaseUser\"}"))).isPresent());
	}

	@Test
	public void rejectsMessageWithNullRequest() {
		assertFalse(new JwtAuthFlowProvider().extractSession(
				HttpRequestResponse.httpRequestResponse(null, HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n{}")))
				.isPresent());
	}
}
