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
}
