package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

public class ResponseAuthUpdateTest extends AbstractTest {

	@Test
	public void rejectsAllNullTokens() {
		assertThrows(IllegalArgumentException.class,
				() -> new ResponseAuthUpdate(null, null, null, "/path", null, null));
	}

	@Test
	public void convenienceConstructorLeavesAuthTokenAbsent() {
		ResponseAuthUpdate update = new ResponseAuthUpdate(LocatedToken.cookie("refreshToken", "r1"), null, null,
				"/refresh", null);
		assertFalse(update.authTokenValue().isPresent());
		assertEquals("r1", update.refreshToken().value());
		assertFalse(update.csrfToken().isPresent());
	}

	@Test
	public void blankSourcePathBecomesNullAndCsrfHeaderWinsOverCookie() {
		ResponseAuthUpdate update = new ResponseAuthUpdate(null, LocatedToken.header("X-CSRF", "header-csrf", false),
				LocatedToken.cookie("csrf", "cookie-csrf"), "  ", null,
				LocatedToken.header("Authorization", "a1", true));
		assertNull(update.sourcePath());
		assertEquals("header-csrf", update.csrfToken().orElse(null));
		assertEquals("a1", update.authTokenValue().orElse(null));
	}

	@Test
	public void csrfFallsBackToCookieThenEmpty() {
		ResponseAuthUpdate onlyCookie = new ResponseAuthUpdate(null, null, LocatedToken.cookie("csrf", "c1"), "/p",
				null);
		assertEquals("c1", onlyCookie.csrfToken().orElse(null));
		ResponseAuthUpdate onlyAuth = new ResponseAuthUpdate(null, null, null, "/p", null,
				LocatedToken.header("Authorization", "a", true));
		assertFalse(onlyAuth.csrfToken().isPresent());
		assertFalse(onlyAuth.authTokenValue().isEmpty());
	}

	@Test
	public void additionalOnlyUpdateIsValidAndNormalized() {
		ResponseAuthUpdate update = new ResponseAuthUpdate(null, null, null, "/refresh", null, null,
				java.util.Arrays.asList(LocatedToken.header("X-Device", "old", false), null,
						LocatedToken.header("x-device", "new", true)));
		assertEquals(1, update.additionalTokens().size());
		assertEquals("new", update.additionalTokens().get(0).value());
		assertTrue(update.additionalTokens().get(0).bearerExpected());
		assertThrows(IllegalArgumentException.class,
				() -> new ResponseAuthUpdate(null, null, null, "/refresh", null, null, java.util.List.of()));
	}
}
