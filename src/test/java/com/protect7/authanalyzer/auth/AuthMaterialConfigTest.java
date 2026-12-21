package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class AuthMaterialConfigTest extends AbstractTest {

	@Test
	public void defaultsUseAuthorizationBearerAndRefreshCookie() {
		AuthMaterialConfig config = AuthMaterialConfig.defaults();
		assertTrue(config.usernameClaim().isEmpty());
		assertEquals(List.of(new AuthMaterialConfig.HeaderSource("Authorization", true)), config.headerSources());
		assertEquals(List.of(new AuthMaterialConfig.CookieSource("refreshToken")), config.cookieSources());
	}

	@Test
	public void headerOnlyAndCookieOnlyConfigsAreValid() {
		assertTrue(new AuthMaterialConfig(Optional.of("sub"),
				List.of(new AuthMaterialConfig.HeaderSource("X-Token", false)), List.of()).headerSources().size() == 1);
		assertTrue(new AuthMaterialConfig(Optional.of("sub"), List.of(),
				List.of(new AuthMaterialConfig.CookieSource("session"))).cookieSources().size() == 1);
	}

	@Test
	public void rejectsAtLeastOneSourceRequired() {
		assertThrows(IllegalArgumentException.class,
				() -> new AuthMaterialConfig(Optional.empty(), List.of(), List.of()));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig(Optional.of(" "),
				List.of(new AuthMaterialConfig.HeaderSource("Authorization", true)), List.of()));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig(null,
				List.of(new AuthMaterialConfig.HeaderSource("Authorization", true)), List.of()));
	}

	@Test
	public void rejectsNullSourcesAndNames() {
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig(Optional.empty(), null, List.of()));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig(Optional.empty(), List.of(), null));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig.HeaderSource(null, false));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig.CookieSource(null));
	}

	@Test
	public void rejectsBlankAndDuplicateSourceNames() {
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig.HeaderSource(" ", false));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig.CookieSource(""));
		assertThrows(IllegalArgumentException.class,
				() -> new AuthMaterialConfig(Optional.empty(),
						List.of(new AuthMaterialConfig.HeaderSource("X-Token", false),
								new AuthMaterialConfig.HeaderSource("x-token", true)),
						List.of()));
		assertThrows(IllegalArgumentException.class, () -> new AuthMaterialConfig(Optional.empty(), List.of(), List
				.of(new AuthMaterialConfig.CookieSource("session"), new AuthMaterialConfig.CookieSource("SESSION"))));
	}

	@Test
	public void defensiveCopiesPreventMutation() {
		List<AuthMaterialConfig.HeaderSource> headers = new ArrayList<>();
		headers.add(new AuthMaterialConfig.HeaderSource("Authorization", true));
		AuthMaterialConfig config = new AuthMaterialConfig(Optional.empty(), headers, List.of());
		headers.clear();
		assertEquals(1, config.headerSources().size());
		assertThrows(UnsupportedOperationException.class,
				() -> config.headerSources().add(new AuthMaterialConfig.HeaderSource("Other", false)));
	}

	@Test
	public void withUsernameClaimRejectsBlankAndNull() {
		assertThrows(IllegalArgumentException.class, () -> AuthMaterialConfig.defaults().withUsernameClaim(" "));
		assertThrows(IllegalArgumentException.class, () -> AuthMaterialConfig.defaults().withUsernameClaim(null));
		assertThrows(IllegalArgumentException.class,
				() -> new AuthMaterialConfig(Optional.of(" "), List.of(), List.of()));
	}

	@Test
	public void withUsernameClaimKeepsSources() {
		AuthMaterialConfig config = AuthMaterialConfig.defaults().withUsernameClaim("sub");
		assertEquals(Optional.of("sub"), config.usernameClaim());
		assertEquals(AuthMaterialConfig.defaults().headerSources(), config.headerSources());
		assertEquals(AuthMaterialConfig.defaults().cookieSources(), config.cookieSources());
	}
}
