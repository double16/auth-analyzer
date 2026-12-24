package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

public class JwtExpiryEdgeTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	@Test
	public void singleArgumentOverloadUsesNow() {
		assertTrue(JwtExpiry.isExpired(jwt("{\"exp\":1}")));
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":9999999999}")));
	}

	@Test
	public void emptyPayloadSegmentIsNotExpired() {
		assertFalse(
				JwtExpiry.isExpired(b64url("{\"alg\":\"HS256\"}") + ".." + b64url("sig"), Instant.ofEpochSecond(100)));
	}

	@Test
	public void whitespacePayloadSegmentIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(b64url("{\"alg\":\"HS256\"}") + "." + b64url("  ") + "." + b64url("sig"),
				Instant.ofEpochSecond(100)));
	}

	@Test
	public void expArrayAndNullAreNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":[1]}"), Instant.ofEpochSecond(100)));
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":null}"), Instant.ofEpochSecond(100)));
	}
}
