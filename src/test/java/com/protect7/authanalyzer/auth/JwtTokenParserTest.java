package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class JwtTokenParserTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String b64(String input) {
		return Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	private static String jwt(String payloadJson) {
		return b64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64url(payloadJson) + "." + b64url("sig");
	}

	private static String jweCompact() {
		return b64url("{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}") + "." + b64url("key") + "." + b64url("iv") + "."
				+ b64url("ciphertext") + "." + b64url("tag");
	}

	@Test
	public void threePartCompactDecodesPayload() {
		assertTrue(JwtTokenParser.isJwt(jwt("{\"username\":\"alice\"}")));
		assertEquals("alice",
				JwtTokenParser.parsePayload(jwt("{\"username\":\"alice\"}")).get("username").getAsString());
	}

	@Test
	public void twoPartUnsecuredDecodesPayload() {
		String token = b64url("{\"alg\":\"none\"}") + "." + b64url("{\"username\":\"alice\"}");
		assertTrue(JwtTokenParser.isJwt(token));
		assertEquals("alice", JwtTokenParser.parsePayload(token).get("username").getAsString());
	}

	@Test
	public void threePartEmptySignatureDecodesPayload() {
		String token = b64url("{\"alg\":\"none\"}") + "." + b64url("{\"username\":\"alice\"}") + ".";
		assertTrue(JwtTokenParser.isJwt(token));
		assertNotNull(JwtTokenParser.parsePayload(token));
	}

	@Test
	public void flattenedJsonSerializationDecodesPayload() {
		String token = "{\"protected\":\"" + b64url("{\"alg\":\"HS256\"}") + "\",\"payload\":\""
				+ b64url("{\"username\":\"alice\"}") + "\",\"signature\":\"" + b64url("sig") + "\"}";
		assertTrue(JwtTokenParser.isJwt(token));
		assertEquals("alice", JwtTokenParser.parsePayload(token).get("username").getAsString());
	}

	@Test
	public void generalJsonSerializationDecodesPayload() {
		String token = "{\"payload\":\"" + b64url("{\"username\":\"alice\"}") + "\",\"signatures\":[{\"protected\":\""
				+ b64url("{\"alg\":\"HS256\"}") + "\",\"signature\":\"" + b64url("sig") + "\"}]}";
		assertTrue(JwtTokenParser.isJwt(token));
		assertNotNull(JwtTokenParser.parsePayload(token));
	}

	@Test
	public void jsonSerializationWithoutProtectedHeaderDecodesPayload() {
		String token = "{\"payload\":\"" + b64url("{\"username\":\"alice\"}") + "\",\"signature\":\"\"}";
		assertTrue(JwtTokenParser.isJwt(token));
		assertNotNull(JwtTokenParser.parsePayload(token));
	}

	@Test
	public void jweCompactIsOpaqueJwt() {
		assertTrue(JwtTokenParser.isJwt(jweCompact()));
		assertNull(JwtTokenParser.parsePayload(jweCompact()));
	}

	@Test
	public void jweJsonIsOpaqueAndCiphertextIsNotDecodedAsClaims() {
		String token = "{\"protected\":\"" + b64url("{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}")
				+ "\",\"encrypted_key\":\"" + b64url("key") + "\",\"iv\":\"" + b64url("iv") + "\",\"ciphertext\":\""
				+ b64url("{\"username\":\"mallory\"}") + "\",\"tag\":\"" + b64url("tag") + "\"}";
		assertTrue(JwtTokenParser.isJwt(token));
		assertNull(JwtTokenParser.parsePayload(token));
	}

	@Test
	public void standardBase64WithPaddingDecodes() {
		String token = b64("{\"alg\":\"HS256\"}") + "." + b64("{\"username\":\"alice\",\"pad\":\"~~~\"}") + "."
				+ b64("sig");
		assertTrue(token.contains("+"));
		assertTrue(JwtTokenParser.isJwt(token));
		assertEquals("alice", JwtTokenParser.parsePayload(token).get("username").getAsString());
	}

	@Test
	public void nullBlankAndPlainTextAreNotJwt() {
		assertFalse(JwtTokenParser.isJwt(null));
		assertFalse(JwtTokenParser.isJwt(""));
		assertFalse(JwtTokenParser.isJwt("   "));
		assertFalse(JwtTokenParser.isJwt("opaque-csrf-token-123456"));
		assertNull(JwtTokenParser.parsePayload(null));
	}

	@Test
	public void wrongPartCountsAndEmptySegmentsAreNotJwt() {
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"HS256\"}")));
		assertFalse(JwtTokenParser.isJwt(jwt("{\"exp\":1}") + ".extra"));
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"HS256\"}") + ".." + b64url("sig")));
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"HS256\"}") + "." + b64url("{\"exp\":1}") + ".extra.1"));
	}

	@Test
	public void nonJsonHeaderOrPayloadIsNotJwt() {
		assertFalse(JwtTokenParser.isJwt(b64url("not-json") + "." + b64url("{\"exp\":1}") + "." + b64url("sig")));
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"HS256\"}") + "." + b64url("[1,2]") + "." + b64url("sig")));
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"HS256\"}") + ".!!!." + b64url("sig")));
	}

	@Test
	public void jweCompactWithNonBase64SegmentIsNotJwt() {
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"RSA-OAEP\"}") + ".key.!!.ciphertext.tag"));
		assertFalse(JwtTokenParser.isJwt(b64url("{\"alg\":\"RSA-OAEP\"}") + "..iv.ciphertext.tag"));
	}

	@Test
	public void jweCompactDirectKeyHasEmptyEncryptedKeySegment() {
		String dir = b64url("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}") + ".." + b64url("iv") + "." + b64url("ct") + "."
				+ b64url("tag");
		assertTrue(JwtTokenParser.isJwt(dir));
		assertNull(JwtTokenParser.parsePayload(dir));
		// An empty IV/ciphertext/tag is still not a JWE, even with alg=dir.
		assertFalse(JwtTokenParser.isJwt(
				b64url("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}") + ".." + b64url("iv") + "." + b64url("ct") + "."));
	}

	@Test
	public void malformedJsonSerializationsAreNotJwt() {
		assertFalse(JwtTokenParser.isJwt("{not json"));
		assertFalse(JwtTokenParser.isJwt("{\"signature\":\"" + b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + b64url("{\"exp\":1}") + "\"}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + b64url("{\"exp\":1}") + "\",\"signatures\":[]}"));
		assertFalse(JwtTokenParser.isJwt("{\"protected\":\"!!!\",\"payload\":\"" + b64url("{\"exp\":1}")
				+ "\",\"signature\":\"" + b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser.isJwt("{\"ciphertext\":\"" + b64url("ct") + "\"}"));
	}

	@Test
	public void surroundingWhitespaceIsTolerated() {
		assertTrue(JwtTokenParser.isJwt("  " + jwt("{\"exp\":1}") + "  "));
	}

	@Test
	public void jweJsonVariants() {
		String valid = jweJsonBase(b64url("{\"alg\":\"RSA-OAEP\"}"), null, b64url("iv"), b64url("ct"), b64url("tag"));
		assertTrue(JwtTokenParser.isJwt(valid));
		// iv present but blank / header present and valid / protected absent
		assertFalse(JwtTokenParser.isJwt(jweJsonBase(null, null, "", b64url("ct"), b64url("tag"))));
		assertTrue(
				JwtTokenParser.isJwt(jweJsonBase(null, "{\"kid\":\"1\"}", b64url("iv"), b64url("ct"), b64url("tag"))));
		assertFalse(JwtTokenParser
				.isJwt(jweJsonBase(null, "\"not-an-object\"", b64url("iv"), b64url("ct"), b64url("tag"))));
		assertFalse(JwtTokenParser.isJwt(jweJsonBase("!!!", null, b64url("iv"), b64url("ct"), b64url("tag"))));
		assertFalse(JwtTokenParser.isJwt(jweJsonBase(null, null, b64url("iv"), "", b64url("tag"))));
		assertFalse(JwtTokenParser.isJwt(jweJsonBase(null, null, b64url("iv"), b64url("ct"), "")));
		// iv absent is acceptable
		assertTrue(JwtTokenParser.isJwt(jweJsonBase(null, null, null, b64url("ct"), b64url("tag"))));
	}

	private static String jweJsonBase(String protectedValue, String headerValue, String iv, String ciphertext,
			String tag) {
		StringBuilder sb = new StringBuilder("{");
		if (protectedValue != null) {
			sb.append("\"protected\":\"").append(protectedValue).append("\",");
		}
		if (headerValue != null) {
			sb.append("\"header\":").append(headerValue).append(",");
		}
		if (iv != null) {
			sb.append("\"iv\":\"").append(iv).append("\",");
		}
		sb.append("\"ciphertext\":\"").append(ciphertext).append("\",\"tag\":\"").append(tag).append("\"}");
		return sb.toString();
	}

	@Test
	public void jsonSerializationHeaderAndProtectedVariants() {
		String payload = b64url("{\"exp\":1}");
		assertTrue(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"header\":{\"kid\":\"1\"},\"signature\":\""
				+ b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser
				.isJwt("{\"payload\":\"" + payload + "\",\"header\":\"x\",\"signature\":\"" + b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser
				.isJwt("{\"payload\":\"" + payload + "\",\"protected\":42,\"signature\":\"" + b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":42,\"signature\":\"" + b64url("sig") + "\"}"));
		assertFalse(JwtTokenParser.isJwt("[\"payload\"]"));
	}

	@Test
	public void signatureValidationVariants() {
		String payload = b64url("{\"exp\":1}");
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"signature\":42}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"signatures\":\"x\"}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"signatures\":[\"x\"]}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"signatures\":[{\"header\":{}}]}"));
		assertFalse(JwtTokenParser.isJwt("{\"payload\":\"" + payload + "\",\"signatures\":[{\"signature\":42}]}"));
		assertTrue(JwtTokenParser
				.isJwt("{\"payload\":\"" + payload + "\",\"signatures\":[{\"signature\":\"" + b64url("sig") + "\"}]}"));
	}

	@Test
	public void invalidBase64LengthIsNotJwt() {
		assertFalse(JwtTokenParser.isJwt("a." + b64url("{\"exp\":1}") + "." + b64url("sig")));
	}
}
