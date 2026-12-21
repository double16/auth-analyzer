package com.protect7.authanalyzer.auth;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Expiry check for JWTs, for display purposes only. A token is expired when it
 * is a three-part Base64URL JWT whose payload carries a numeric {@code exp}
 * claim (seconds since the epoch) that is {@code <=} the reference instant.
 * Tokens that are not JWTs, are malformed, or have no numeric {@code exp} are
 * never reported as expired. Signatures are not verified.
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
		try {
			String[] parts = token.trim().split("\\.", -1);
			if (parts.length != 3) {
				return false;
			}
			JsonObject payload = decodeSegment(parts[1]);
			if (payload == null) {
				return false;
			}
			for (Map.Entry<String, JsonElement> entry : payload.entrySet()) {
				if (!"exp".equalsIgnoreCase(entry.getKey())) {
					continue;
				}
				JsonElement element = entry.getValue();
				if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
					return false;
				}
				return new BigDecimal(element.getAsNumber().toString())
						.compareTo(BigDecimal.valueOf(now.getEpochSecond())) <= 0;
			}
			return false;
		} catch (Exception e) {
			return false;
		}
	}

	private static JsonObject decodeSegment(String input) {
		try {
			String padded = input + "===".substring(0, (4 - input.length() % 4) % 4);
			String decoded = new String(Base64.getUrlDecoder().decode(padded), StandardCharsets.UTF_8);
			if (decoded.isBlank()) {
				return null;
			}
			return JsonParser.parseString(decoded).getAsJsonObject();
		} catch (Exception e) {
			return null;
		}
	}
}
