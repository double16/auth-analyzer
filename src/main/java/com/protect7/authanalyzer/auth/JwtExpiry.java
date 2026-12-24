package com.protect7.authanalyzer.auth;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Objects;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Expiry check for JWTs. A token is expired when its decodable payload carries
 * a numeric {@code exp} claim (seconds since the epoch) that is {@code <=} the
 * reference instant. Decodable forms cover compact signed and unsecured JWTs
 * and JWS JSON serializations. Encrypted JWE tokens, tokens that are not JWTs,
 * malformed tokens, and tokens with no numeric {@code exp} are never reported
 * as expired or expiring. Signatures are not verified.
 */
public final class JwtExpiry {

	private JwtExpiry() {
	}

	/**
	 * Returns true when {@code token} is a JWT whose {@code exp} is {@code <=} now.
	 */
	public static boolean isExpired(String token) {
		return isExpired(token, Instant.now());
	}

	/**
	 * Returns true when {@code token} is a JWT whose numeric {@code exp} is
	 * {@code <=} {@code now}.
	 */
	public static boolean isExpired(String token, Instant now) {
		Objects.requireNonNull(now, "now must not be null");
		return expiresWithin(token, now, Duration.ZERO);
	}

	/**
	 * Returns true when {@code token} is a JWT whose numeric {@code exp} is
	 * {@code <=} {@code now} plus {@code window} (inclusive, so a token expiring
	 * exactly at the window edge, or already expired, qualifies).
	 */
	public static boolean expiresWithin(String token, Instant now, Duration window) {
		Objects.requireNonNull(now, "now must not be null");
		Objects.requireNonNull(window, "window must not be null");
		return expValue(token).map(exp -> exp.compareTo(nowAsDecimal(now.plus(window))) <= 0).orElse(false);
	}

	/**
	 * Returns true when {@code token} is a JWT whose numeric {@code exp} is
	 * strictly after {@code now} plus {@code window}. A token expiring exactly at
	 * the window edge, already expired, or with no decodable numeric {@code exp}
	 * returns false.
	 */
	public static boolean expiresAfter(String token, Instant now, Duration window) {
		Objects.requireNonNull(now, "now must not be null");
		Objects.requireNonNull(window, "window must not be null");
		return expValue(token).map(exp -> exp.compareTo(nowAsDecimal(now.plus(window))) > 0).orElse(false);
	}

	private static Optional<BigDecimal> expValue(String token) {
		if (token == null || token.isBlank()) {
			return Optional.empty();
		}
		JsonObject payload = JwtTokenParser.parsePayload(token);
		if (payload == null) {
			return Optional.empty();
		}
		try {
			for (Map.Entry<String, JsonElement> entry : payload.entrySet()) {
				if (!"exp".equalsIgnoreCase(entry.getKey())) {
					continue;
				}
				JsonElement element = entry.getValue();
				if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
					return Optional.empty();
				}
				return Optional.of(new BigDecimal(element.getAsNumber().toString()));
			}
			return Optional.empty();
		} catch (Exception e) {
			return Optional.empty();
		}
	}

	private static BigDecimal nowAsDecimal(Instant instant) {
		return BigDecimal.valueOf(instant.getEpochSecond()).add(BigDecimal.valueOf(instant.getNano()).movePointLeft(9));
	}
}
