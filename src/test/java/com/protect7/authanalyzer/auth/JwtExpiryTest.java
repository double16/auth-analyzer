package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

public class JwtExpiryTest {

	private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000L);

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	@Test
	public void pastExpIsExpired() {
		assertTrue(JwtExpiry.isExpired(jwt("{\"username\":\"alice\",\"exp\":1699996400}"), NOW));
	}

	@Test
	public void expEqualToNowIsExpired() {
		assertTrue(JwtExpiry.isExpired(jwt("{\"exp\":1700000000}"), NOW));
	}

	@Test
	public void futureExpIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":1700003600}"), NOW));
	}

	@Test
	public void fractionalExpAtNowIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":1700000000.5}"), NOW));
	}

	@Test
	public void fractionalExpBeforeNowIsExpired() {
		assertTrue(JwtExpiry.isExpired(jwt("{\"exp\":1699999999.5}"), NOW));
	}

	@Test
	public void fractionalExpWithinCurrentSecondIsExpired() {
		// Regression: comparing against the truncated epoch second made an exp
		// inside the current second look unexpired until the second rolled over.
		assertTrue(JwtExpiry.isExpired(jwt("{\"exp\":1700000000.5}"), Instant.ofEpochSecond(1700000000L, 900_000_000)));
		assertFalse(
				JwtExpiry.isExpired(jwt("{\"exp\":1700000000.95}"), Instant.ofEpochSecond(1700000000L, 900_000_000)));
	}

	@Test
	public void missingExpIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"username\":\"alice\"}"), NOW));
	}

	@Test
	public void stringExpIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":\"1699996400\"}"), NOW));
	}

	@Test
	public void booleanExpIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":true}"), NOW));
	}

	@Test
	public void expClaimIsCaseInsensitive() {
		assertTrue(JwtExpiry.isExpired(jwt("{\"EXP\":1699996400}"), NOW));
	}

	@Test
	public void twoPartUnsecuredTokenWithPastExpIsExpired() {
		assertTrue(JwtExpiry.isExpired(b64url("{\"alg\":\"none\"}") + "." + b64url("{\"exp\":1}"), NOW));
	}

	@Test
	public void emptySignatureTokenWithPastExpIsExpired() {
		assertTrue(JwtExpiry.isExpired(b64url("{\"alg\":\"none\"}") + "." + b64url("{\"exp\":1}") + ".", NOW));
	}

	@Test
	public void flattenedJsonSerializationWithPastExpIsExpired() {
		String token = "{\"protected\":\"" + b64url("{\"alg\":\"HS256\"}") + "\",\"payload\":\"" + b64url("{\"exp\":1}")
				+ "\",\"signature\":\"" + b64url("sig") + "\"}";
		assertTrue(JwtExpiry.isExpired(token, NOW));
	}

	@Test
	public void jweCompactIsNeverExpired() {
		String token = b64url("{\"alg\":\"RSA-OAEP\"}") + "." + b64url("key") + "." + b64url("iv") + "."
				+ b64url("{\"exp\":1}") + "." + b64url("tag");
		assertFalse(JwtExpiry.isExpired(token, NOW));
	}

	@Test
	public void fourPartTokenIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("{\"exp\":1}") + ".extra", NOW));
	}

	@Test
	public void malformedPayloadIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(b64url("{\"alg\":\"HS256\"}") + ".!!!." + b64url("sig"), NOW));
	}

	@Test
	public void nonObjectPayloadIsNotExpired() {
		assertFalse(JwtExpiry.isExpired(jwt("[\"exp\"]"), NOW));
		assertFalse(JwtExpiry.isExpired(jwt("\"exp\""), NOW));
	}

	@Test
	public void nullBlankAndOpaqueTokensAreNotExpired() {
		assertFalse(JwtExpiry.isExpired(null, NOW));
		assertFalse(JwtExpiry.isExpired("", NOW));
		assertFalse(JwtExpiry.isExpired("   ", NOW));
		assertFalse(JwtExpiry.isExpired("opaque-csrf-token-123456", NOW));
	}

	@Test
	public void nullNowThrows() {
		assertThrows(NullPointerException.class, () -> JwtExpiry.isExpired(jwt("{\"exp\":1}"), null));
	}

	@Test
	public void paddedPayloadStillDecodes() {
		// Payload chosen so the padded encoding differs from the unpadded one.
		String token = b64url("{\"alg\":\"HS256\"}") + "." + b64url("{\"exp\":1}") + "." + b64url("sig");
		assertTrue(JwtExpiry.isExpired(token, NOW));
	}

	@Test
	public void expiresWithinWindow() {
		assertTrue(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000059}"), NOW, Duration.ofSeconds(60)));
		assertTrue(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000060}"), NOW, Duration.ofSeconds(60)));
		assertTrue(JwtExpiry.expiresWithin(jwt("{\"exp\":1699999999}"), NOW, Duration.ofSeconds(60)));
	}

	@Test
	public void notExpiresBeyondWindow() {
		assertFalse(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000061}"), NOW, Duration.ofSeconds(60)));
		assertFalse(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000060.5}"), NOW, Duration.ofSeconds(60)));
	}

	@Test
	public void expiresWithinZeroWindowMatchesIsExpired() {
		assertTrue(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000000}"), NOW, Duration.ZERO));
		assertFalse(JwtExpiry.expiresWithin(jwt("{\"exp\":1700000000.5}"), NOW, Duration.ZERO));
	}

	@Test
	public void expiresWithinRejectsNonJwtAndMissingExp() {
		assertFalse(JwtExpiry.expiresWithin(jwt("{\"username\":\"alice\"}"), NOW, Duration.ofSeconds(60)));
		assertFalse(JwtExpiry.expiresWithin(jwt("{\"exp\":\"1699996400\"}"), NOW, Duration.ofSeconds(60)));
		assertFalse(JwtExpiry.expiresWithin(null, NOW, Duration.ofSeconds(60)));
		assertFalse(JwtExpiry.expiresWithin("opaque-token", NOW, Duration.ofSeconds(60)));
	}

	@Test
	public void expiresWithinNullArgumentsThrow() {
		assertThrows(NullPointerException.class,
				() -> JwtExpiry.expiresWithin(jwt("{\"exp\":1}"), null, Duration.ZERO));
		assertThrows(NullPointerException.class, () -> JwtExpiry.expiresWithin(jwt("{\"exp\":1}"), NOW, null));
	}

	@Test
	public void expiresAfterBeyondWindow() {
		assertTrue(JwtExpiry.expiresAfter(jwt("{\"exp\":1700000121}"), NOW, Duration.ofMinutes(2)));
		assertTrue(JwtExpiry.expiresAfter(jwt("{\"exp\":1700000120.5}"), NOW, Duration.ofMinutes(2)));
	}

	@Test
	public void expiresAfterFalseAtOrWithinWindowEdge() {
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"exp\":1700000120}"), NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"exp\":1700000119}"), NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"exp\":1699999999}"), NOW, Duration.ofMinutes(2)));
	}

	@Test
	public void expiresAfterRejectsNonJwtAndMissingExp() {
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"username\":\"alice\"}"), NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"exp\":\"1700000121\"}"), NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter(jwt("{\"exp\":[1700000121]}"), NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter(null, NOW, Duration.ofMinutes(2)));
		assertFalse(JwtExpiry.expiresAfter("opaque-token", NOW, Duration.ofMinutes(2)));
	}

	@Test
	public void expiresAfterNullArgumentsThrow() {
		assertThrows(NullPointerException.class, () -> JwtExpiry.expiresAfter(jwt("{\"exp\":1}"), null, Duration.ZERO));
		assertThrows(NullPointerException.class, () -> JwtExpiry.expiresAfter(jwt("{\"exp\":1}"), NOW, null));
	}
}
