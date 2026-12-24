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

	private static String unsecured(String payloadJson) {
		return b64url("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + b64url(payloadJson);
	}

	private static String flattenedJson(String payloadJson) {
		return "{\"protected\":\"" + b64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "\",\"payload\":\""
				+ b64url(payloadJson) + "\",\"signature\":\"" + b64url("sig") + "\"}";
	}

	private static String generalJson(String payloadJson) {
		return "{\"payload\":\"" + b64url(payloadJson) + "\",\"signatures\":[{\"protected\":\""
				+ b64url("{\"alg\":\"HS256\"}") + "\",\"signature\":\"" + b64url("sig") + "\"}]}";
	}

	private static String jweCompact() {
		return b64url("{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}") + "." + b64url("key") + "." + b64url("iv") + "."
				+ b64url("ciphertext") + "." + b64url("tag");
	}

	private static String jweJson(String ciphertextJson) {
		return "{\"protected\":\"" + b64url("{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}") + "\",\"encrypted_key\":\""
				+ b64url("key") + "\",\"iv\":\"" + b64url("iv") + "\",\"ciphertext\":\"" + b64url(ciphertextJson)
				+ "\",\"tag\":\"" + b64url("tag") + "\"}";
	}

	private static HttpRequestResponse message(String rawRequestHeaders) {
		HttpService service = HttpService.httpService(HOST, 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"GET /protected HTTP/1.1\r\nHost: " + HOST + "\r\n" + rawRequestHeaders + "\r\n\r\n");
		HttpResponse response = HttpResponse
				.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static HttpRequestResponse messageWithResponse(String requestLine, String rawRequestHeaders,
			String rawResponse) {
		HttpService service = HttpService.httpService(HOST, 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				requestLine + "\r\nHost: " + HOST + "\r\n" + rawRequestHeaders + "\r\n\r\n");
		return HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(rawResponse));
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
	public void refreshResponseBodyAuthAndSetCookieRefreshAreUsed() {
		String oldRefresh = jwt("{\"id\":\"r1\"}");
		String newRefresh = jwt("{\"id\":\"r2\"}");
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(messageWithResponse("POST /refresh HTTP/1.1",
				"Cookie: refreshToken=" + oldRefresh + "\r\nX-CSRF-Token: csrf-req",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken=" + newRefresh
						+ "; Path=/; HttpOnly\r\n\r\n{\"token\":\"" + auth + "\",\"user\":{\"username\":\"nested\"}}"));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
		assertEquals(LocatedToken.Kind.HEADER, material.get().getAuthLocatedToken().kind());
		assertEquals("Authorization", material.get().getAuthLocatedToken().name());
		assertTrue(material.get().getAuthLocatedToken().bearerExpected());
		assertEquals(newRefresh, material.get().getRefreshToken().orElse(null));
		assertEquals("csrf-req", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void responseSetCookieCsrfOverridesRequestCookie() {
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(messageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + auth + "\r\nCookie: csrfToken=old-csrf",
				"HTTP/1.1 200 OK\r\nSet-Cookie: csrfToken=new-csrf; Path=/\r\n\r\n{}"));
		assertTrue(material.isPresent());
		assertEquals("new-csrf", material.get().getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertFalse(material.get().getCsrfHeaderToken().isPresent());
	}

	@Test
	public void responseCsrfHeaderOverridesRequestHeader() {
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(messageWithResponse("GET /protected HTTP/1.1",
				"Authorization: Bearer " + auth + "\r\nX-CSRF-Token: old-csrf",
				"HTTP/1.1 200 OK\r\nX-CSRF-Token: new-csrf\r\n\r\n{}"));
		assertTrue(material.isPresent());
		assertEquals("new-csrf", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void bodyCsrfIsFallbackWhenNoCookieOrHeader() {
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(messageWithResponse("GET /protected HTTP/1.1", "Authorization: Bearer " + auth,
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrfToken\":\"body-csrf\"}"));
		assertTrue(material.isPresent());
		assertEquals("body-csrf", material.get().getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("X-CSRF-Token", material.get().getCsrfHeaderToken().map(LocatedToken::name).orElse(null));
		assertFalse(material.get().getCsrfCookieToken().isPresent());
	}

	@Test
	public void non2xxResponseMaterialIsIgnored() {
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(messageWithResponse("GET /protected HTTP/1.1", "Authorization: Bearer " + auth,
						"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken="
								+ jwt("{\"id\":\"r2\"}") + "\r\n\r\n{\"token\":\"" + jwt("{\"username\":\"bob\"}")
								+ "\"}"));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertFalse(material.get().getRefreshToken().isPresent());
	}

	@Test
	public void nestedAndNonJsonBodyJwtsAreIgnored() {
		String nested = jwt("{\"username\":\"alice\"}");
		assertFalse(new JwtAuthFlowProvider().extractSession(messageWithResponse("GET /protected HTTP/1.1", "",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"token\":\"" + nested + "\"}}"))
				.isPresent());
		assertFalse(new JwtAuthFlowProvider().extractSession(messageWithResponse("GET /protected HTTP/1.1", "",
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + nested)).isPresent());
	}

	@Test
	public void refreshSignalledBodyJwtIsNotUsedAsAuth() {
		assertFalse(
				new JwtAuthFlowProvider()
						.extractSession(
								messageWithResponse("GET /protected HTTP/1.1", "",
										"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\""
												+ jwt("{\"typ\":\"refresh\",\"username\":\"alice\"}") + "\"}"))
						.isPresent());
	}

	@Test
	public void responseUpdateExtractedWithoutUsername() {
		String oldRefresh = jwt("{\"id\":\"r1\"}");
		String newRefresh = jwt("{\"id\":\"r2\"}");
		HttpRequestResponse message = messageWithResponse("GET /csrf HTTP/1.1", "Cookie: refreshToken=" + oldRefresh,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrfToken=csrf-new; Path=/\r\n\r\n{\"csrfToken\":\"csrf-new\"}");
		assertFalse(new JwtAuthFlowProvider().extractSession(message).isPresent());
		assertEquals(oldRefresh, new JwtAuthFlowProvider().requestRefreshTokenValue(message).orElse(null));
		var update = new JwtAuthFlowProvider().extractResponseUpdate(message);
		assertTrue(update.isPresent());
		assertEquals("csrf-new", update.get().csrfCookie().value());
		assertNull(update.get().refreshToken());
		assertEquals("/csrf", update.get().sourcePath());
	}

	@Test
	public void responseUpdateIsEmptyWhenResponseCarriesNoTokens() {
		HttpRequestResponse message = messageWithResponse("GET /csrf HTTP/1.1",
				"Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(message).isPresent());
	}

	@Test
	public void responseUpdateCarriesAuthTokenIssuedInBody() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequestResponse message = messageWithResponse("POST /refresh HTTP/1.1",
				"Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + auth + "\"}");
		var update = new JwtAuthFlowProvider().extractResponseUpdate(message);
		assertTrue(update.isPresent());
		assertEquals(auth, update.get().authTokenValue().orElse(null));
		assertNull(update.get().refreshToken());
	}

	@Test
	public void responseUpdateDoesNotTreatRefreshSignalledBodyTokenAsAuth() {
		HttpRequestResponse message = messageWithResponse("POST /refresh HTTP/1.1",
				"Cookie: refreshToken=" + jwt("{\"id\":\"r1\"}"),
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\""
						+ jwt("{\"typ\":\"refresh\",\"username\":\"alice\"}") + "\"}");
		assertFalse(new JwtAuthFlowProvider().extractResponseUpdate(message).isPresent());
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
	@Test
	public void supportsRefreshOnlyWithSender() {
		assertFalse(new JwtAuthFlowProvider().supportsRefresh());
		assertTrue(new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> null).supportsRefresh());
		assertTrue(new JwtAuthFlowProvider().refreshPaths().isEmpty());
	}

	@Test
	public void refreshAuthTokenReplaysCapturedTemplateWithCurrentRefreshToken() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		String currentRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"current\"}");
		String newRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"new\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=stale-template\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", oldAuth, true),
				LocatedToken.cookie("refreshToken", currentRefresh), null, null, null, "/api/auth/refresh", template,
				null, null);
		java.util.List<HttpRequest> sent = new java.util.ArrayList<>();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> {
			sent.add(request);
			return HttpRequestResponse.httpRequestResponse(request,
					HttpResponse.httpResponse(
							"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken="
									+ newRefresh + "; Path=/\r\n\r\n{\"token\":\"" + newAuth + "\"}"));
		});
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + oldAuth), current);
		assertTrue(refreshed.isPresent());
		assertEquals(newAuth, refreshed.get().getAuthToken());
		assertEquals(newRefresh, refreshed.get().getRefreshToken().orElse(null));
		assertEquals(1, sent.size());
		assertEquals("/api/auth/refresh", sent.get(0).pathWithoutQuery());
		assertTrue(sent.get(0).headerValue("Cookie").contains("refreshToken=" + currentRefresh));
		assertFalse(sent.get(0).headerValue("Cookie").contains("stale-template"));
	}

	@Test
	public void refreshAuthTokenPreservesRefreshCapture() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		String currentRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"current\"}");
		String newRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"new\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=stale-template\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", oldAuth, true),
				LocatedToken.cookie("refreshToken", currentRefresh), null, null, null, "/api/auth/refresh", template,
				null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse(
								"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: refreshToken="
										+ newRefresh + "; Path=/\r\n\r\n{\"token\":\"" + newAuth + "\"}")));
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + oldAuth), current);
		assertTrue(refreshed.isPresent());
		assertEquals("/api/auth/refresh", refreshed.get().getTokenRefreshPath().orElse(null));
		assertTrue(refreshed.get().getTokenRefreshRequest().isPresent());
	}

	@Test
	public void refreshAuthTokenEmptyWithoutSenderOrCapture() {
		String auth = jwt("{\"username\":\"alice\"}");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null);
		assertFalse(new JwtAuthFlowProvider().refreshAuthToken(message("Authorization: Bearer " + auth), current)
				.isPresent());
		AtomicInteger sends = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> {
			sends.incrementAndGet();
			return null;
		});
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), current).isPresent());
		assertFalse(provider.refreshAuthToken(null, current).isPresent());
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), null).isPresent());
		assertEquals(0, sends.get());
	}

	@Test
	public void refreshAuthTokenEmptyWhenResponseIssuesSameAuth() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + auth + "\"}")));
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), current).isPresent());
	}

	@Test
	public void refreshAuthTokenAcceptsCsrfOnlyUpdateWithSameAuth() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nX-CSRF-Token: new-csrf\r\n\r\n{}")));
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + auth), current);
		assertTrue(refreshed.isPresent());
		assertEquals(auth, refreshed.get().getAuthToken());
		assertEquals("new-csrf", refreshed.get().getCsrfToken().orElse(null));
		assertEquals("r1", refreshed.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshAuthTokenAcceptsCsrfCookieOnlyUpdate() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request, HttpResponse
						.httpResponse("HTTP/1.1 200 OK\r\nSet-Cookie: csrfToken=new-csrf; Path=/\r\n\r\n{}")));
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + auth), current);
		assertTrue(refreshed.isPresent());
		assertEquals(auth, refreshed.get().getAuthToken());
		assertEquals("new-csrf", refreshed.get().getCsrfCookieToken().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void refreshAuthTokenAppliesNewAuthAndCsrfTogether() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", oldAuth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
								+ "X-CSRF-Token: new-csrf\r\n\r\n{\"token\":\"" + newAuth + "\"}")));
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + oldAuth), current);
		assertTrue(refreshed.isPresent());
		assertEquals(newAuth, refreshed.get().getAuthToken());
		assertEquals("new-csrf", refreshed.get().getCsrfToken().orElse(null));
	}

	@Test
	public void refreshAuthTokenEmptyWhenSameAuthAndSameCsrf() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
								+ "X-CSRF-Token: old-csrf\r\n\r\n{\"token\":\"" + auth + "\"}")));
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), current).isPresent());
	}

	@Test
	public void refreshCsrfTokenUsesCapturedCsrfTemplate() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /csrf HTTP/1.1\r\nHost: " + HOST + "\r\nX-CSRF-Token: stale-csrf\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, null, null, "/csrf", template, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nX-CSRF-Token: new-csrf\r\n\r\n{}")));
		var refreshed = provider.refreshCsrfToken(message("Authorization: Bearer " + auth), current);
		assertTrue(refreshed.isPresent());
		assertEquals("new-csrf", refreshed.get().getCsrfToken().orElse(null));
		assertEquals(auth, refreshed.get().getAuthToken());
		assertEquals("r1", refreshed.get().getRefreshToken().orElse(null));
	}

	@Test
	public void refreshCsrfTokenEmptyWithoutCapture() {
		String auth = jwt("{\"username\":\"alice\"}");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true), null,
				LocatedToken.header("X-CSRF-Token", "old-csrf", false), null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> null);
		assertFalse(provider.refreshCsrfToken(message("Authorization: Bearer " + auth), current).isPresent());
	}

	@Test
	public void refreshAuthTokenRecordsHookEntryOnChangeAndClearsContext() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", oldAuth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		java.util.List<HttpRequestResponse> recorded = new java.util.ArrayList<>();
		java.util.List<ExchangeRecord.Kind> kinds = new java.util.ArrayList<>();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + newAuth + "\"}")),
				sent -> {
					recorded.add(sent);
					RefreshSendContext.current().ifPresent(context -> kinds.add(context.kind()));
				});
		assertTrue(provider.refreshAuthToken(message("Authorization: Bearer " + oldAuth), current).isPresent());
		assertEquals(1, recorded.size());
		assertEquals(List.of(ExchangeRecord.Kind.AUTH_REFRESH), kinds);
		assertFalse(RefreshSendContext.current().isPresent());
	}

	@Test
	public void refreshAuthTokenRecordsHookEntryEvenWhenMaterialUnchanged() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		AtomicInteger recorded = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + auth + "\"}")),
				sent -> recorded.incrementAndGet());
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), current).isPresent());
		assertEquals(1, recorded.get());
	}

	@Test
	public void refreshCsrfTokenRecordsHookEntryWithCsrfKind() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /csrf HTTP/1.1\r\nHost: " + HOST + "\r\nX-CSRF-Token: stale-csrf\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, null, null, "/csrf", template, null);
		java.util.List<ExchangeRecord.Kind> kinds = new java.util.ArrayList<>();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nX-CSRF-Token: new-csrf\r\n\r\n{}")),
				sent -> RefreshSendContext.current().ifPresent(context -> kinds.add(context.kind())));
		assertTrue(provider.refreshCsrfToken(message("Authorization: Bearer " + auth), current).isPresent());
		assertEquals(List.of(ExchangeRecord.Kind.CSRF_REFRESH), kinds);
		assertFalse(RefreshSendContext.current().isPresent());
	}

	@Test
	public void refreshAuthTokenSurvivesThrowingRecordingHook() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", oldAuth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"" + newAuth + "\"}")),
				sent -> {
					throw new RuntimeException("recording boom");
				});
		assertTrue(provider.refreshAuthToken(message("Authorization: Bearer " + oldAuth), current).isPresent());
		assertFalse(RefreshSendContext.current().isPresent());
	}

	@Test
	public void refreshAuthTokenDoesNotRecordWhenSenderReturnsNull() {
		String auth = jwt("{\"username\":\"alice\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /refresh HTTP/1.1\r\nHost: " + HOST + "\r\nCookie: refreshToken=r1\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/refresh", template, null, null);
		AtomicInteger recorded = new AtomicInteger();
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(), request -> null,
				sent -> recorded.incrementAndGet());
		assertFalse(provider.refreshAuthToken(message("Authorization: Bearer " + auth), current).isPresent());
		assertEquals(0, recorded.get());
	}

	@Test
	public void noteRefreshCaptureExposesTokenAndCsrfPaths() {
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider();
		provider.noteRefreshCapture(null);
		assertTrue(provider.refreshPaths().isEmpty());
		provider.noteRefreshCapture(
				new AuthMaterial("alice", LocatedToken.header("Authorization", jwt("{\"username\":\"alice\"}"), true),
						null, null, null, null, "/api/auth/refresh", null, "/api/auth/csrf", null));
		assertEquals(List.of("/api/auth/refresh", "/api/auth/csrf"), provider.refreshPaths());
	}

	@Test
	public void extractResponseUpdateCapturesAdditionalJwtsFromRefreshRequestAndResponse() {
		String oldAuth = jwt("{\"username\":\"alice\"}");
		String newAuth = jwt("{\"username\":\"alice\",\"exp\":9999999999}");
		String deviceRequest = jwt("{\"device\":\"request\"}");
		String deviceResponse = jwt("{\"device\":\"response\"}");
		String cookieRequest = jwt("{\"cookie\":\"request\"}");
		String cookieResponse = jwt("{\"cookie\":\"response\"}");
		String newRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"new\"}");
		HttpRequestResponse message = messageWithResponse("POST /api/auth/refresh",
				"Authorization: Bearer " + oldAuth + "\r\nX-Device-Token: Bearer " + deviceRequest
						+ "\r\nX-Not-Jwt: plain-value\r\nX-CSRF-Token: old-csrf\r\nCookie: refreshToken=old"
						+ "; deviceCookie=" + cookieRequest,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Device-Token: " + deviceResponse
						+ "\r\nSet-Cookie: refreshToken=" + newRefresh + "; Path=/\r\nSet-Cookie: deviceCookie="
						+ cookieResponse + "; Path=/\r\n\r\n{\"token\":\"" + newAuth + "\"}");
		var update = new JwtAuthFlowProvider().extractResponseUpdate(message);
		assertTrue(update.isPresent());
		assertEquals(2, update.get().additionalTokens().size());
		assertEquals(deviceResponse,
				update.get().additionalTokens().stream().filter(token -> token.kind() == LocatedToken.Kind.HEADER)
						.findFirst().map(LocatedToken::value).orElse(null));
		assertEquals(cookieResponse,
				update.get().additionalTokens().stream().filter(token -> token.kind() == LocatedToken.Kind.COOKIE)
						.findFirst().map(LocatedToken::value).orElse(null));
	}

	@Test
	public void extractSessionAndNonReissuingResponseDoNotCaptureAdditionalTokens() {
		String auth = jwt("{\"username\":\"alice\"}");
		String device = jwt("{\"device\":\"d1\"}");
		var session = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + auth + "\r\nX-Device-Token: Bearer " + device));
		assertTrue(session.isPresent());
		assertTrue(session.get().getAdditionalTokens().isEmpty());
		assertFalse(
				new JwtAuthFlowProvider()
						.extractResponseUpdate(
								message("Authorization: Bearer " + auth + "\r\nX-Device-Token: Bearer " + device))
						.isPresent());
	}

	@Test
	public void refreshAuthTokenUpdatesAdditionalTokensOnAdditionalOnlyChange() {
		String auth = jwt("{\"username\":\"alice\"}");
		String oldDevice = jwt("{\"device\":\"old\"}");
		String newDevice = jwt("{\"device\":\"new\"}");
		String newRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"new\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"POST /api/auth/refresh HTTP/1.1\r\nHost: " + HOST + "\r\nX-Device-Token: Bearer stale\r\n"
						+ "Cookie: refreshToken=stale\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), null, null, null, "/api/auth/refresh", template, null, null,
				null, List.of(LocatedToken.header("X-Device-Token", oldDevice, true)));
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nX-Device-Token: " + newDevice
								+ "\r\nSet-Cookie: refreshToken=" + newRefresh + "; Path=/\r\n\r\n{}")));
		var refreshed = provider.refreshAuthToken(message("Authorization: Bearer " + auth), current);
		assertTrue(refreshed.isPresent());
		assertEquals(auth, refreshed.get().getAuthToken());
		assertEquals(1, refreshed.get().getAdditionalTokens().size());
		assertEquals(newDevice, refreshed.get().getAdditionalTokens().get(0).value());
	}

	@Test
	public void refreshCsrfTokenUpdatesAdditionalTokensOnAdditionalOnlyChange() {
		String auth = jwt("{\"username\":\"alice\"}");
		String oldDevice = jwt("{\"device\":\"old\"}");
		String newDevice = jwt("{\"device\":\"new\"}");
		String newRefresh = jwt("{\"typ\":\"refresh\",\"id\":\"new\"}");
		HttpRequest template = HttpRequest.httpRequest(HttpService.httpService(HOST, 443, true),
				"GET /api/auth/csrf HTTP/1.1\r\nHost: " + HOST + "\r\nX-Device-Token: Bearer stale\r\n\r\n");
		AuthMaterial current = new AuthMaterial("alice", LocatedToken.header("Authorization", auth, true),
				LocatedToken.cookie("refreshToken", "r1"), LocatedToken.header("X-CSRF-Token", "old-csrf", false), null,
				null, null, null, "/api/auth/csrf", template, null,
				List.of(LocatedToken.header("X-Device-Token", oldDevice, true)));
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(AuthMaterialConfig.defaults(),
				request -> HttpRequestResponse.httpRequestResponse(request,
						HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nX-CSRF-Token: old-csrf\r\nX-Device-Token: "
								+ newDevice + "\r\nSet-Cookie: refreshToken=" + newRefresh + "; Path=/\r\n\r\n{}")));
		var refreshed = provider.refreshCsrfToken(message("Authorization: Bearer " + auth), current);
		assertTrue(refreshed.isPresent());
		assertEquals("old-csrf", refreshed.get().getCsrfToken().orElse(null));
		assertEquals(newDevice, refreshed.get().getAdditionalTokens().get(0).value());
	}

	@Test
	public void extractsTwoPartUnsecuredAuthToken() {
		String auth = unsecured("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
	}

	@Test
	public void extractsEmptySignatureAuthToken() {
		String auth = b64url("{\"alg\":\"none\"}") + "." + b64url("{\"username\":\"alice\"}") + ".";
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals(auth, material.get().getAuthToken());
	}

	@Test
	public void extractsFlattenedJsonSerializationAuthToken() {
		String auth = flattenedJson("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
	}

	@Test
	public void extractsGeneralJsonSerializationAuthToken() {
		String auth = generalJson("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals(auth, material.get().getAuthToken());
	}

	@Test
	public void extractsStandardBase64PaddedAuthToken() {
		String auth = Base64.getEncoder().encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
				+ Base64.getEncoder()
						.encodeToString("{\"username\":\"alice\",\"pad\":\"~~~\"}".getBytes(StandardCharsets.UTF_8))
				+ "." + Base64.getEncoder().encodeToString("sig".getBytes(StandardCharsets.UTF_8));
		var material = new JwtAuthFlowProvider().extractSession(message("Authorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
	}

	@Test
	public void jweCompactCookieIsRefreshOnly() {
		String auth = jwt("{\"username\":\"alice\"}");
		String refresh = jweCompact();
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + auth + "\r\nCookie: refreshToken=" + refresh));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
	}

	@Test
	public void jweJsonCookieIsRefreshOnlyAndCiphertextIsNotDecoded() {
		String auth = jwt("{\"username\":\"alice\"}");
		String refresh = jweJson("{\"username\":\"mallory\"}");
		var material = new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + auth + "\r\nCookie: refreshToken=" + refresh));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(refresh, material.get().getRefreshToken().orElse(null));
		assertFalse(new JwtAuthFlowProvider().extractSession(message("Cookie: refreshToken=" + refresh)).isPresent());
	}

	@Test
	public void extractsJsonSerializationAuthTokenFromResponseBody() {
		String auth = flattenedJson("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider().extractSession(messageWithResponse("POST /refresh HTTP/1.1",
				"Cookie: refreshToken=old", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\""
						+ auth.replace("\"", "\\\"") + "\"}"));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
	}

	@Test
	public void extractResponseUpdateCapturesOpaqueJweAsAdditionalToken() {
		String auth = jwt("{\"username\":\"alice\"}");
		String device = jweCompact();
		var update = new JwtAuthFlowProvider().extractResponseUpdate(messageWithResponse("POST /refresh HTTP/1.1",
				"Authorization: Bearer " + auth, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Device-Token: "
						+ device + "\r\n\r\n{\"token\":\"" + auth + "\"}"));
		assertTrue(update.isPresent());
		assertEquals(1, update.get().additionalTokens().size());
		assertEquals(device, update.get().additionalTokens().get(0).value());
	}

	@Test
	public void fourPartAndMalformedJsonSerializationsAreNotAuthTokens() {
		assertFalse(new JwtAuthFlowProvider()
				.extractSession(message("Authorization: Bearer " + jwt("{\"username\":\"alice\"}") + ".extra"))
				.isPresent());
		assertFalse(new JwtAuthFlowProvider()
				.extractSession(
						message("Authorization: Bearer {\"payload\":\"" + b64url("{\"username\":\"alice\"}") + "\"}"))
				.isPresent());
	}

	@Test
	public void opaqueNonRefreshCandidateIsSkippedForAuthWithoutFailing() {
		AuthMaterialConfig cfg = config(List.of(new AuthMaterialConfig.HeaderSource("X-Device-Token", false),
				new AuthMaterialConfig.HeaderSource("Authorization", true)), List.of());
		String auth = jwt("{\"username\":\"alice\"}");
		var material = new JwtAuthFlowProvider(cfg)
				.extractSession(message("X-Device-Token: " + jweCompact() + "\r\nAuthorization: Bearer " + auth));
		assertTrue(material.isPresent());
		assertEquals("alice", material.get().getUsername());
		assertEquals(auth, material.get().getAuthToken());
	}
}
