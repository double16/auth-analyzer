package com.protect7.authanalyzer.auth;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Expiry check for JWTs, for display purposes only. A token is expired when its
 * decodable payload carries a numeric {@code exp} claim (seconds since the
 * epoch) that is {@code <=} the reference instant. Decodable forms cover
 * compact signed and unsecured JWTs and JWS JSON serializations. Encrypted JWE
 * tokens, tokens that are not JWTs, malformed tokens, and tokens with no
 * numeric {@code exp} are never reported as expired. Signatures are not
 * verified.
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
		if (token == null || token.isBlank()) {
			return false;
		}
		JsonObject payload = JwtTokenParser.parsePayload(token);
		if (payload == null) {
			return false;
		}
		try {
			for (Map.Entry<String, JsonElement> entry : payload.entrySet()) {
				if (!"exp".equalsIgnoreCase(entry.getKey())) {
					continue;
				}
				JsonElement element = entry.getValue();
				if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
					return false;
				}
				return new BigDecimal(element.getAsNumber().toString()).compareTo(nowAsDecimal(now)) <= 0;
			}
			return false;
		} catch (Exception e) {
			return false;
		}
	}

	private static BigDecimal nowAsDecimal(Instant now) {
		return BigDecimal.valueOf(now.getEpochSecond()).add(BigDecimal.valueOf(now.getNano()).movePointLeft(9));
	}
}
