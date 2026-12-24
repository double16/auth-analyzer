package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.time.Instant;

public class AuthMaterialTest extends AbstractTest {

	@Test
	public void constructorValidatesUsernameAndToken() {
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterial(null, "token", null, null, null));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterial("", "token", null, null, null));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterial("alice", null, null, null, null));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterial("alice", "", null, null, null));
	}

	@Test
	public void blankOptionalTokensAreNormalizedToNull() {
		AuthMaterial material = new AuthMaterial("alice", "token", "  ", "", Instant.now());
		assertTrue(material.getCsrfToken().isEmpty());
		assertTrue(material.getRefreshToken().isEmpty());
	}

	@Test
	public void missingLastSeenAtDefaultsToNow() {
		AuthMaterial material = new AuthMaterial("alice", "token", null, null, null);
		assertTrue(material.getLastSeenAt() != null);
	}

	@Test
	public void isSameMaterialIgnoresTimestampButComparesTokens() {
		Instant a = Instant.now();
		Instant b = a.plusSeconds(60);
		AuthMaterial reference = new AuthMaterial("alice", "token", "csrf", "refresh", a);

		assertTrue(reference.isSameMaterial(new AuthMaterial("alice", "token", "csrf", "refresh", b)));
		assertFalse(reference.isSameMaterial(new AuthMaterial("alice", "other-token", "csrf", "refresh", b)));
		assertFalse(reference.isSameMaterial(new AuthMaterial("alice", "token", null, "refresh", b)));
		assertFalse(reference.isSameMaterial(new AuthMaterial("alice", "token", "csrf", null, b)));
		assertFalse(reference.isSameMaterial(new AuthMaterial("bob", "token", "csrf", "refresh", b)));
		assertFalse(reference.isSameMaterial(null));
	}

	@Test
	public void isSameUserOnlyComparesUsername() {
		AuthMaterial reference = new AuthMaterial("alice", "token", null, null, null);
		assertTrue(reference.isSameUser(new AuthMaterial("alice", "different", null, null, null)));
		assertFalse(reference.isSameUser(new AuthMaterial("bob", "token", null, null, null)));
		assertFalse(reference.isSameUser(null));
	}

	@Test
	public void locatedConstructorsExposeProvenance() {
		AuthMaterial material = new AuthMaterial("alice", LocatedToken.cookie("session", "auth-token"),
				LocatedToken.cookie("refreshToken", "refresh-value"),
				LocatedToken.header("X-CSRF-Token", "csrf-header", false), LocatedToken.cookie("xsrf", "csrf-cookie"),
				Instant.now());
		assertEquals(LocatedToken.Kind.COOKIE, material.getAuthLocatedToken().kind());
		assertEquals("session", material.getAuthLocatedToken().name());
		assertEquals("auth-token", material.getAuthToken());
		assertEquals("refresh-value", material.getRefreshToken().orElse(null));
		assertEquals("csrf-header", material.getCsrfHeaderToken().map(LocatedToken::value).orElse(null));
		assertEquals("csrf-cookie", material.getCsrfCookieToken().map(LocatedToken::value).orElse(null));
		assertEquals("csrf-header", material.getCsrfToken().orElse(null));
	}

	@Test
	public void mergeKeepsBaseRefreshTokenWhenUpdateOmitsItAndReplacesItWhenPresent() {
		AuthMaterial base = new AuthMaterial("alice", "old-auth", "old-csrf", "old-refresh", Instant.now());
		AuthMaterial withoutRefresh = AuthMaterial.merge(base,
				new AuthMaterial("alice", "new-auth", "new-csrf", null, Instant.now()));
		assertEquals("new-auth", withoutRefresh.getAuthToken());
		assertEquals("old-refresh", withoutRefresh.getRefreshToken().orElse(null));
		AuthMaterial withRefresh = AuthMaterial.merge(base,
				new AuthMaterial("alice", "new-auth", "new-csrf", "new-refresh", Instant.now()));
		assertEquals("new-refresh", withRefresh.getRefreshToken().orElse(null));
	}

	@Test
	public void mergeDropsRefreshRequestWhenRefreshPathChanges() {
		HttpRequest oldRequest = HttpRequest.httpRequest(HttpService.httpService("example.com", 443, true),
				"GET /old HTTP/1.1\r\nHost: example.com\r\n\r\n");
		AuthMaterial base = new AuthMaterial("alice", "old-auth", "old-csrf", "old-refresh", Instant.now(), "/old",
				oldRequest, "/old-csrf", oldRequest);
		AuthMaterial update = new AuthMaterial("alice", "new-auth", "new-csrf", "new-refresh", Instant.now());

		AuthMaterial changed = AuthMaterial.merge(base, update, "/new", "/new-csrf");
		assertEquals("/new", changed.getTokenRefreshPath().orElse(null));
		assertFalse(changed.getTokenRefreshRequest().isPresent());
		assertEquals("/new-csrf", changed.getCsrfRefreshPath().orElse(null));
		assertFalse(changed.getCsrfRefreshRequest().isPresent());

		AuthMaterial samePath = AuthMaterial.merge(base, update, "/old", "/old-csrf");
		assertTrue(samePath.getTokenRefreshRequest().isPresent());
		assertEquals(oldRequest, samePath.getTokenRefreshRequest().get());
		assertTrue(samePath.getCsrfRefreshRequest().isPresent());

		AuthMaterial noPath = AuthMaterial.merge(base, update, null, null);
		assertEquals("/old", noPath.getTokenRefreshPath().orElse(null));
		assertTrue(noPath.getTokenRefreshRequest().isPresent());
	}

	@Test
	public void legacyConstructorMapsLocations() {
		AuthMaterial material = new AuthMaterial("alice", "token", "csrf", "refresh", Instant.now());
		assertEquals("Authorization", material.getAuthLocatedToken().name());
		assertTrue(material.getAuthLocatedToken().bearerExpected());
		assertEquals("refreshToken", material.getRefreshLocatedToken().map(LocatedToken::name).orElse(null));
		assertEquals("X-CSRF-Token", material.getCsrfHeaderToken().map(LocatedToken::name).orElse(null));
		assertFalse(material.getCsrfCookieToken().isPresent());
	}

	@Test
	public void isSameMaterialDistinguishesTokenLocations() {
		AuthMaterial headerAuth = new AuthMaterial("alice", LocatedToken.header("Authorization", "token", true), null,
				null, null, Instant.now());
		AuthMaterial cookieAuth = new AuthMaterial("alice", LocatedToken.cookie("session", "token"), null, null, null,
				Instant.now());
		assertFalse(headerAuth.isSameMaterial(cookieAuth));
	}

	@Test
	public void locatedTokenValidatesInput() {
		assertThrows(IllegalArgumentException.class, () -> new LocatedToken(null, "n", "v", false));
		assertThrows(IllegalArgumentException.class,
				() -> new LocatedToken(LocatedToken.Kind.HEADER, null, "v", false));
		assertThrows(IllegalArgumentException.class,
				() -> new LocatedToken(LocatedToken.Kind.HEADER, "n", null, false));
		assertThrows(IllegalArgumentException.class, () -> LocatedToken.cookie(" ", "value"));
		assertThrows(IllegalArgumentException.class, () -> LocatedToken.header("X", " ", false));
		assertThrows(IllegalArgumentException.class, () -> new LocatedToken(LocatedToken.Kind.COOKIE, "c", "v", true));
		assertThrows(IllegalArgumentException.class,
				() -> new AuthMaterial("alice", null, null, null, null, Instant.now()));
	}

	@Test
	public void toStringRedactsTokens() {
		AuthMaterial material = new AuthMaterial("alice", "super-secret-token", "csrf", "refresh", null);
		String text = material.toString();
		assertFalse(text.contains("super-secret-token"));
		assertFalse(text.contains("csrf"));
		assertFalse(text.contains("refresh"));
		assertTrue(text.contains("alice"));
	}

	@Test
	public void refreshCaptureGettersExposePathsAndCopies() {
		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest tokenRequest = HttpRequest.httpRequest(service,
				"GET /token-refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		HttpRequest csrfRequest = HttpRequest.httpRequest(service,
				"GET /csrf-refresh HTTP/1.1\r\nHost: example.com\r\n\r\n");
		AuthMaterial material = new AuthMaterial("alice", "token", null, null, Instant.now(), "/token-refresh",
				tokenRequest, "/csrf-refresh", csrfRequest);

		assertEquals("/token-refresh", material.getTokenRefreshPath().orElse(null));
		assertEquals("/csrf-refresh", material.getCsrfRefreshPath().orElse(null));
		assertEquals(tokenRequest, material.getTokenRefreshRequest().orElse(null));
		assertEquals(csrfRequest, material.getCsrfRefreshRequest().orElse(null));
	}

	@Test
	public void refreshCaptureDefaultsToEmpty() {
		AuthMaterial material = new AuthMaterial("alice", "token", null, null, Instant.now());
		assertTrue(material.getTokenRefreshPath().isEmpty());
		assertTrue(material.getCsrfRefreshPath().isEmpty());
		assertTrue(material.getTokenRefreshRequest().isEmpty());
		assertTrue(material.getCsrfRefreshRequest().isEmpty());
	}

	@Test
	public void gettersExposeOptionalTokens() {
		AuthMaterial material = new AuthMaterial("alice", "token", "csrf-value", "refresh-value", Instant.now());
		assertEquals("alice", material.getUsername());
		assertEquals("token", material.getAuthToken());
		assertEquals("csrf-value", material.getCsrfToken().orElse(null));
		assertEquals("refresh-value", material.getRefreshToken().orElse(null));
	}

	@Test
	public void hasSameShapeIgnoresValuesAndUsername() {
		AuthMaterial alice = new AuthMaterial("alice", "token-a", "csrf-a", "refresh-a", Instant.now());
		AuthMaterial bob = new AuthMaterial("bob", "token-b", "csrf-b", "refresh-b", Instant.now().plusSeconds(60));
		assertTrue(alice.hasSameShape(bob));
		assertTrue(alice.hasSameShape(alice));
		assertFalse(alice.hasSameShape(null));
	}

	@Test
	public void hasSameShapeDistinguishesLocationBearerAndPresence() {
		AuthMaterial reference = new AuthMaterial("alice", "token", "csrf", "refresh", Instant.now());
		assertFalse(reference.hasSameShape(new AuthMaterial("alice", LocatedToken.header("Authorization", "t", false),
				null, null, null, Instant.now())));
		assertFalse(reference.hasSameShape(new AuthMaterial("alice", "token", null, "refresh", Instant.now())));
		assertFalse(reference.hasSameShape(new AuthMaterial("alice", "token", "csrf", null, Instant.now())));
		assertFalse(reference.hasSameShape(new AuthMaterial("alice", LocatedToken.header("Authorization", "t", true),
				LocatedToken.cookie("other", "r"), LocatedToken.header("X-CSRF-Token", "c", false), null,
				Instant.now())));
	}

	@Test
	public void hostKeyAndRefreshCaptureCopyPreserveOtherFields() {
		AuthMaterial material = new AuthMaterial("alice", LocatedToken.header("Authorization", "t", true), null,
				LocatedToken.header("X-CSRF-Token", "c", false), null, Instant.now(), null, null, null, null,
				"example.com:443:true");
		assertEquals("example.com:443:true", material.getHostKey().orElse(null));
		AuthMaterial copied = material.withRefreshCaptures("/refresh", null, "/csrf-refresh", null);
		assertEquals("/refresh", copied.getTokenRefreshPath().orElse(null));
		assertEquals("/csrf-refresh", copied.getCsrfRefreshPath().orElse(null));
		assertEquals("example.com:443:true", copied.getHostKey().orElse(null));
		assertEquals("t", copied.getAuthToken());
		assertTrue(new AuthMaterial("alice", "t", null, null, null).getHostKey().isEmpty());
	}

	@Test
	public void additionalTokensNormalizeDedupSortAndAreUnmodifiable() {
		AuthMaterial material = new AuthMaterial("alice", LocatedToken.header("Authorization", "a", true), null, null,
				null, Instant.now(), null, null, null, null, null,
				java.util.Arrays.asList(LocatedToken.header("x-device", "old", false),
						LocatedToken.cookie("device", "cookie-value"), null,
						LocatedToken.header("X-Device", "new", true)));
		assertEquals(2, material.getAdditionalTokens().size());
		assertEquals(LocatedToken.Kind.COOKIE, material.getAdditionalTokens().get(0).kind());
		assertEquals("new", material.getAdditionalTokens().get(1).value());
		assertTrue(material.getAdditionalTokens().get(1).bearerExpected());
		assertThrows(UnsupportedOperationException.class,
				() -> material.getAdditionalTokens().add(LocatedToken.header("X", "y", false)));
		assertTrue(new AuthMaterial("alice", "token", null, null, null).getAdditionalTokens().isEmpty());
	}

	@Test
	public void mergeUpsertsAdditionalTokensByLocationKeepingAbsent() {
		AuthMaterial base = new AuthMaterial("alice", LocatedToken.header("Authorization", "old", true), null, null,
				null, Instant.now(), null, null, null, null, null,
				java.util.List.of(LocatedToken.header("X-Device", "device-1", false),
						LocatedToken.cookie("session2", "cookie-1")));
		AuthMaterial update = new AuthMaterial("alice", LocatedToken.header("Authorization", "new", true), null, null,
				null, Instant.now(), null, null, null, null, null,
				java.util.List.of(LocatedToken.header("x-device", "device-2", false)));
		AuthMaterial merged = AuthMaterial.merge(base, update);
		assertEquals(2, merged.getAdditionalTokens().size());
		assertEquals("cookie-1",
				merged.getAdditionalTokens().stream().filter(token -> token.kind() == LocatedToken.Kind.COOKIE)
						.findFirst().map(LocatedToken::value).orElse(null));
		assertEquals("device-2",
				merged.getAdditionalTokens().stream().filter(token -> token.kind() == LocatedToken.Kind.HEADER)
						.findFirst().map(LocatedToken::value).orElse(null));
		assertTrue(AuthMaterial.merge(base, new AuthMaterial("alice", "new", null, null, Instant.now()))
				.getAdditionalTokens().equals(base.getAdditionalTokens()));
	}

	@Test
	public void additionalTokensAffectSameMaterialAndShapeAndCopiesPreserveThem() {
		AuthMaterial withAdditional = new AuthMaterial("alice", LocatedToken.header("Authorization", "a", true), null,
				null, null, Instant.now(), null, null, null, null, null,
				java.util.List.of(LocatedToken.header("X-Device", "d1", false)));
		AuthMaterial withoutAdditional = new AuthMaterial("alice", LocatedToken.header("Authorization", "a", true),
				null, null, null, Instant.now());
		assertFalse(withAdditional.isSameMaterial(withoutAdditional));
		assertFalse(withAdditional.hasSameShape(withoutAdditional));
		assertEquals(withAdditional.getAdditionalTokens(),
				withAdditional.withHostKey("example.com:443:true").getAdditionalTokens());
		assertEquals(withAdditional.getAdditionalTokens(),
				withAdditional.withRefreshCaptures("/r", null, "/c", null).getAdditionalTokens());
	}
}
