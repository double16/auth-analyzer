package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.protect7.authanalyzer.support.AbstractTest;
import org.junit.After;
import org.junit.Test;

public class RefreshSendContextTest extends AbstractTest {

	@After
	public void clear() {
		RefreshSendContext.clear();
	}

	@Test
	public void setAndCurrentRoundTripThenClear() {
		assertFalse(RefreshSendContext.current().isPresent());
		RefreshSendContext.set("alice", ExchangeRecord.Kind.CSRF_REFRESH);
		assertTrue(RefreshSendContext.current().isPresent());
		assertEquals("alice", RefreshSendContext.current().get().username());
		assertEquals(ExchangeRecord.Kind.CSRF_REFRESH, RefreshSendContext.current().get().kind());
		RefreshSendContext.clear();
		assertFalse(RefreshSendContext.current().isPresent());
	}

	@Test
	public void rejectsBlankUsernameAndNonRefreshKinds() {
		assertThrows(IllegalArgumentException.class,
				() -> RefreshSendContext.set(null, ExchangeRecord.Kind.AUTH_REFRESH));
		assertThrows(IllegalArgumentException.class,
				() -> RefreshSendContext.set(" ", ExchangeRecord.Kind.AUTH_REFRESH));
		assertThrows(IllegalArgumentException.class, () -> RefreshSendContext.set("alice", ExchangeRecord.Kind.RETRY));
		assertThrows(IllegalArgumentException.class, () -> RefreshSendContext.set("alice", null));
	}
}
