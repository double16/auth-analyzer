package com.protect7.authanalyzer.auth;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Recognises and decodes JWTs in every known serialization. Compact signed JWTs
 * (three parts), unsecured JWTs (two parts, or three with an empty signature),
 * JWS JSON serializations (flattened and general) and JWE JSON serializations
 * are handled. JWE compact (five parts) and JWE JSON serializations are
 * encrypted: they are recognised as JWTs but their claims cannot be read
 * without the decryption key, so they yield no payload. Payloads and headers
 * may use either Base64 alphabet (URL-safe or standard), padded or unpadded.
 * Signatures are not verified and nothing is decrypted; this is a capture tool,
 * not an auth verifier. Every method is fail-safe: malformed input is simply
 * not a JWT.
 */
final class JwtTokenParser {

	private JwtTokenParser() {
	}

	/** The decoded payload, or {@code null} for opaque (JWE) or non-JWT values. */
	static JsonObject parsePayload(String token) {
		return parse(token).payload();
	}

	/**
	 * Whether {@code token} is a JWT in any recognised serialization, including
	 * encrypted JWE forms.
	 */
	static boolean isJwt(String token) {
		return parse(token).jwt();
	}

	/**
	 * Classification of a token value: {@code jwt} marks any recognised
	 * serialization, {@code payload} holds the decoded claims for decodable forms
	 * and is {@code null} for opaque JWE forms and non-JWTs.
	 */
	record Parsed(JsonObject payload, boolean jwt) {
	}

	static Parsed parse(String token) {
		if (token == null || token.isBlank()) {
			return new Parsed(null, false);
		}
		String trimmed = token.trim();
		if (trimmed.startsWith("{")) {
			return parseJsonSerialization(trimmed);
		}
		return parseCompact(trimmed);
	}

	private static Parsed parseCompact(String token) {
		String[] parts = token.split("\\.", -1);
		if (parts.length == 2 || parts.length == 3) {
			JsonObject header = decodeJsonObject(parts[0]);
			JsonObject payload = header == null ? null : decodeJsonObject(parts[1]);
			return payload == null ? new Parsed(null, false) : new Parsed(payload, true);
		}
		if (parts.length == 5) {
			// JWE compact: header.encrypted-key.iv.ciphertext.tag — payload is encrypted.
			JsonObject header = decodeJsonObject(parts[0]);
			if (header == null) {
				return new Parsed(null, false);
			}
			// With alg=dir the key is the shared symmetric key itself, so the
			// encrypted-key segment is empty (RFC 7516 §5.1); every other alg
			// carries an encrypted key.
			boolean direct = "dir".equalsIgnoreCase(header.get("alg") != null && header.get("alg").isJsonPrimitive()
					? header.get("alg").getAsString()
					: null);
			if (parts[1].isEmpty() && !direct) {
				return new Parsed(null, false);
			}
			if (!parts[1].isEmpty() && decodeBase64(parts[1]) == null) {
				return new Parsed(null, false);
			}
			for (int i = 2; i < parts.length; i++) {
				if (decodeBase64(parts[i]) == null) {
					return new Parsed(null, false);
				}
			}
			return new Parsed(null, true);
		}
		return new Parsed(null, false);
	}

	private static Parsed parseJsonSerialization(String token) {
		JsonObject root;
		try {
			JsonElement parsed = JsonParser.parseString(token);
			if (!parsed.isJsonObject()) {
				return new Parsed(null, false);
			}
			root = parsed.getAsJsonObject();
		} catch (Exception e) {
			return new Parsed(null, false);
		}
		if (isJweJson(root)) {
			return isValidJweJson(root) ? new Parsed(null, true) : new Parsed(null, false);
		}
		JsonElement payloadElement = root.get("payload");
		if (payloadElement == null || !payloadElement.isJsonPrimitive()
				|| !payloadElement.getAsJsonPrimitive().isString()) {
			return new Parsed(null, false);
		}
		JsonElement protectedElement = root.get("protected");
		if (protectedElement != null
				&& (!protectedElement.isJsonPrimitive() || !protectedElement.getAsJsonPrimitive().isString()
						|| decodeJsonObject(protectedElement.getAsString()) == null)) {
			return new Parsed(null, false);
		}
		JsonElement headerElement = root.get("header");
		if (headerElement != null && !headerElement.isJsonObject()) {
			return new Parsed(null, false);
		}
		if (!hasValidSignature(root)) {
			return new Parsed(null, false);
		}
		JsonObject payload = decodeJsonObject(payloadElement.getAsString());
		return payload == null ? new Parsed(null, false) : new Parsed(payload, true);
	}

	private static boolean isJweJson(JsonObject root) {
		return root.has("ciphertext") || root.has("tag") || root.has("iv") || root.has("encrypted_key");
	}

	private static boolean isValidJweJson(JsonObject root) {
		if (!isNonEmptyString(root.get("ciphertext")) || !isNonEmptyString(root.get("tag"))) {
			return false;
		}
		JsonElement iv = root.get("iv");
		if (iv != null && !isNonEmptyString(iv)) {
			return false;
		}
		JsonElement protectedElement = root.get("protected");
		if (protectedElement != null
				&& (!protectedElement.isJsonPrimitive() || !protectedElement.getAsJsonPrimitive().isString()
						|| decodeJsonObject(protectedElement.getAsString()) == null)) {
			return false;
		}
		JsonElement headerElement = root.get("header");
		return headerElement == null || headerElement.isJsonObject();
	}

	private static boolean hasValidSignature(JsonObject root) {
		JsonElement signature = root.get("signature");
		if (signature != null) {
			return signature.isJsonPrimitive() && signature.getAsJsonPrimitive().isString();
		}
		JsonElement signatures = root.get("signatures");
		if (signatures == null || !signatures.isJsonArray() || signatures.getAsJsonArray().isEmpty()) {
			return false;
		}
		for (JsonElement entry : signatures.getAsJsonArray()) {
			if (!entry.isJsonObject() || !isString(entry.getAsJsonObject().get("signature"))) {
				return false;
			}
		}
		return true;
	}

	private static boolean isString(JsonElement element) {
		return element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString();
	}

	private static boolean isNonEmptyString(JsonElement element) {
		return isString(element) && !element.getAsString().isBlank();
	}

	private static JsonObject decodeJsonObject(String segment) {
		byte[] bytes = decodeBase64(segment);
		if (bytes == null) {
			return null;
		}
		String decoded = new String(bytes, StandardCharsets.UTF_8);
		if (decoded.isBlank()) {
			return null;
		}
		try {
			JsonElement parsed = JsonParser.parseString(decoded);
			return parsed.isJsonObject() ? parsed.getAsJsonObject() : null;
		} catch (Exception e) {
			return null;
		}
	}

	private static byte[] decodeBase64(String input) {
		if (input == null || input.isBlank() || input.length() % 4 == 1) {
			return null;
		}
		String padded = input + "===".substring(0, (4 - input.length() % 4) % 4);
		try {
			return Base64.getUrlDecoder().decode(padded);
		} catch (IllegalArgumentException e) {
			try {
				return Base64.getDecoder().decode(padded);
			} catch (IllegalArgumentException ignored) {
				return null;
			}
		}
	}
}
