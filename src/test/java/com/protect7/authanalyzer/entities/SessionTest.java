package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

import org.junit.Test;

import com.google.gson.ExclusionStrategy;
import com.google.gson.FieldAttributes;
import com.protect7.authanalyzer.support.AbstractTest;

public class SessionTest extends AbstractTest {

	private Session makeSession(String name) {
		return new Session(name, "X-Original: 1", false, "X-Remove: 2", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), null);
	}

	@Test
	public void constructorAndGetters() throws Exception {
		Session session = makeSession("session-1");
		assertEquals("session-1", session.getName());
		assertEquals("X-Original: 1", session.getHeadersToReplace());
		assertFalse(session.isRemoveHeaders());
		assertEquals("X-Remove: 2", session.getHeadersToRemove());
		assertFalse(session.isFilterRequestsWithSameHeader());
		assertFalse(session.isRestrictToScope());
		assertFalse(session.isTestCors());
		assertFalse(session.isAddIfMissing());
		assertEquals(null, session.getScopeUrl());
		assertEquals(0, session.getTabbedPaneRequestIndex());
		assertEquals(0, session.getTabbedPaneResponseIndex());

		session.setHeadersToReplace("X-New: 2");
		assertEquals("X-New: 2", session.getHeadersToReplace());

		session.setRemoveHeaders(true);
		assertTrue(session.isRemoveHeaders());

		session.setHeadersToRemove("X-Remove: 99");
		assertEquals("X-Remove: 99", session.getHeadersToRemove());

		session.setFilterRequestsWithSameHeader(true);
		assertTrue(session.isFilterRequestsWithSameHeader());

		session.setRestrictToScope(true);
		assertTrue(session.isRestrictToScope());

		session.setTestCors(true);
		assertTrue(session.isTestCors());

		session.setAddIfMissing(true);
		assertTrue(session.isAddIfMissing());

		session.setTabbedPaneRequestIndex(2);
		assertEquals(2, session.getTabbedPaneRequestIndex());

		session.setTabbedPaneResponseIndex(3);
		assertEquals(3, session.getTabbedPaneResponseIndex());

		session.setScopeUrl(URI.create("https://example.com/"));
		assertEquals("https://example.com/", session.getScopeUrl().toString());
	}

	@Test
	public void getTokenByNameReturnsMatchingTokenOrNull() {
		Token token = new TokenBuilder().setName("csrf").setValue("v").build();
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(token);

		Session session = new Session("name", "", false, "", false, false, null, false, tokens, new ArrayList<>(),
				null);

		assertEquals(token, session.getTokenByName("csrf"));
		assertNull(session.getTokenByName("does-not-exist"));
	}

	@Test
	public void requestResponseMapRoundTrip() {
		Session session = makeSession("s");
		AnalyzerRequestResponse analyzer = new AnalyzerRequestResponse(null,
				com.protect7.authanalyzer.util.BypassConstants.NA, "info", -1, -1);
		session.putRequestResponse(1, analyzer);
		assertEquals(analyzer, session.getRequestResponseMap().get(1));
		session.clearRequestResponseMap();
		assertTrue(session.getRequestResponseMap().isEmpty());
	}

	@Test
	public void tokensAreDefensivelyCopiedAndUnmodifiable() {
		ArrayList<Token> tokens = new ArrayList<>();
		tokens.add(new TokenBuilder().setName("csrf").setValue("v").build());
		Session session = makeSession("s");
		session.setTokens(tokens);
		tokens.clear();
		assertEquals(1, session.getTokens().size());
		try {
			session.getTokens().add(new TokenBuilder().setName("x").setValue("v").build());
			assertTrue("getTokens() must return an unmodifiable view", false);
		} catch (UnsupportedOperationException expected) {
			// expected
		}
	}

	@Test
	public void setTokensWithNullReplacesWithEmptyList() {
		Session session = makeSession("s");
		session.setTokens(null);
		assertTrue(session.getTokens().isEmpty());
	}

	@Test
	public void setMatchAndReplaceListWithNullReplacesWithEmptyList() {
		Session session = makeSession("s");
		session.setMatchAndReplaceList(null);
		assertTrue(session.getMatchAndReplaceList().isEmpty());
	}

	@Test
	public void matchAndReplaceListAreDefensivelyCopiedAndUnmodifiable() {
		ArrayList<MatchAndReplace> rules = new ArrayList<>();
		rules.add(new MatchAndReplace("a", "b", false));
		Session session = makeSession("s");
		session.setMatchAndReplaceList(rules);
		rules.clear();
		assertEquals(1, session.getMatchAndReplaceList().size());
		try {
			session.getMatchAndReplaceList().add(new MatchAndReplace("x", "y", false));
			assertTrue("getMatchAndReplaceList() must return an unmodifiable view", false);
		} catch (UnsupportedOperationException expected) {
			// expected
		}
	}

	@Test
	public void requestResponseMapIsThreadSafeUnderConcurrentPuts() throws InterruptedException {
		Session session = makeSession("s");
		int threads = 8;
		int putsPerThread = 25;
		CountDownLatch start = new CountDownLatch(1);
		java.util.concurrent.atomic.AtomicInteger nextKey = new java.util.concurrent.atomic.AtomicInteger();
		List<Thread> workers = new ArrayList<>();
		for (int i = 0; i < threads; i++) {
			workers.add(new Thread(() -> {
				try {
					start.await();
					for (int j = 0; j < putsPerThread; j++) {
						int key = nextKey.getAndIncrement();
						session.putRequestResponse(key, new AnalyzerRequestResponse(null,
								com.protect7.authanalyzer.util.BypassConstants.NA, "info", -1, -1));
					}
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}));
		}
		for (Thread worker : workers) {
			worker.start();
		}
		start.countDown();
		for (Thread worker : workers) {
			worker.join(10000);
		}
		assertEquals(threads * putsPerThread, session.getRequestResponseMap().size());
	}

	@Test
	public void exclusionStrategySkipsRuntimeOnlyFields() {
		Session session = makeSession("s");
		ExclusionStrategy strategy = session.getExclusionStrategy();

		java.util.Set<String> skippedSessionFields = java.util.Set.of("tabbedPaneRequestIndex",
				"tabbedPaneResponseIndex", "requestResponseMap", "statusPanel", "disabled", "manualOverride");
		for (java.lang.reflect.Field field : Session.class.getDeclaredFields()) {
			FieldAttributes fa = new FieldAttributes(field);
			assertEquals("skip behavior for " + field.getName(), skippedSessionFields.contains(field.getName()),
					strategy.shouldSkipField(fa));
		}

		for (java.lang.reflect.Field field : Token.class.getDeclaredFields()) {
			FieldAttributes fa = new FieldAttributes(field);
			assertEquals("skip behavior for " + field.getName(), field.getName().equals("requestResponse"),
					strategy.shouldSkipField(fa));
		}

		assertFalse(strategy.shouldSkipClass(Session.class));
		assertFalse(strategy.shouldSkipClass(Token.class));
	}
}
