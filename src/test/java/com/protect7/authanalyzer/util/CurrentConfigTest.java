package com.protect7.authanalyzer.util;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.filter.OnlyProxyFilter;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import static org.junit.Assert.*;

public class CurrentConfigTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		AuthAnalyzerExtension.mainPanel = new MainPanel();
		resetConfig();
	}

	@After
	public void tearDown() {
		resetConfig();
	}

	private static void resetConfig() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(null);
		config.setRespectResponseCodeForSameStatus(true);
		config.setRespectResponseCodeForSimilarFlag(true);
		config.setDerivationForSimilarStatus(5);
		config.setDropOriginal(false);
		if (config.isRunning()) {
			config.setRunning(false);
		}
	}

	private static Session makeSession(String name) {
		return new Session(name, "", false, "", false, false, null, false, new ArrayList<>(), new ArrayList<>(), null);
	}

	@Test
	public void singletonIdentity() {
		assertSame(CurrentConfig.getCurrentConfig(), CurrentConfig.getCurrentConfig());
	}

	@Test
	public void requestFiltersRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		OnlyProxyFilter filter = new OnlyProxyFilter(0, "desc");
		config.addRequestFilter(filter);
		assertEquals(1, config.getRequestFilterList().size());
		assertEquals(filter, config.getRequestFilterAt(0));
	}

	@Test
	public void sessionsRoundTripAndLookup() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session first = makeSession("first");
		Session second = makeSession("second");
		config.addSession(first);
		config.addSession(second);
		assertEquals(2, config.getSessions().size());
		assertEquals(first, config.getSessionByName("first"));
		assertEquals(second, config.getSessionByName("second"));
		assertNull(config.getSessionByName("does-not-exist"));
		config.clearSessionList();
		assertTrue(config.getSessions().isEmpty());
	}

	@Test
	public void sessionNamesMustBeUniqueForLookup() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session session = makeSession("same-name");
		config.addSession(session);
		config.addSession(makeSession("same-name"));
		assertEquals(session, config.getSessionByName("same-name"));
	}

	@Test
	public void getNextMapIdIsUniqueAcrossThreads() throws InterruptedException {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		int threadCount = 8;
		int idsPerThread = 50;
		Set<Integer> seen = ConcurrentHashMap.newKeySet();
		CountDownLatch start = new CountDownLatch(1);
		List<Thread> workers = new ArrayList<>();
		for (int i = 0; i < threadCount; i++) {
			workers.add(new Thread(() -> {
				try {
					start.await();
					for (int j = 0; j < idsPerThread; j++) {
						seen.add(config.getNextMapId());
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
		assertEquals(threadCount * idsPerThread, seen.size());
	}

	@Test
	public void nextMapIdIncrements() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		int first = config.getNextMapId();
		int second = config.getNextMapId();
		assertEquals(first + 1, second);
	}

	@Test
	public void dropOriginalRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertFalse(config.isDropOriginal());
		config.setDropOriginal(true);
		assertTrue(config.isDropOriginal());
	}

	@Test
	public void statusRespectFlagsRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertTrue(config.isRespectResponseCodeForSameStatus());
		config.setRespectResponseCodeForSameStatus(false);
		assertFalse(config.isRespectResponseCodeForSameStatus());
		config.setRespectResponseCodeForSameStatus(true);

		assertTrue(config.isRespectResponseCodeForSimilarStatus());
		config.setRespectResponseCodeForSimilarFlag(false);
		assertFalse(config.isRespectResponseCodeForSimilarStatus());
		config.setRespectResponseCodeForSimilarFlag(true);

		assertEquals(5, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(11);
		assertEquals(11, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(5);
	}

	@Test
	public void tableModelRoundTrip() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertNull(config.getTableModel());
		RequestTableModel tableModel = new RequestTableModel();
		config.setTableModel(tableModel);
		assertEquals(tableModel, config.getTableModel());
	}

	@Test
	public void clearSessionRequestMapsEmptiesEverySessionMap() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Session session = makeSession("s");
		config.addSession(session);

		HttpService service = HttpService.httpService("example.com", 80, false);
		HttpRequest request = HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET / HTTP/1.1\r\n\r\n".getBytes()));
		HttpResponse response = HttpResponse.httpResponse("HTTP/1.1 200 OK\r\n\r\n");
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, response);
		com.protect7.authanalyzer.entities.AnalyzerRequestResponse analyzerRequestResponse = new com.protect7.authanalyzer.entities.AnalyzerRequestResponse(
				message, BypassConstants.NA, "info", 200, 0);
		session.putRequestResponse(1, analyzerRequestResponse);
		assertFalse(session.getRequestResponseMap().isEmpty());

		config.clearSessionRequestMaps();
		assertTrue(session.getRequestResponseMap().isEmpty());
	}

	@Test
	public void executorAndControllerProvided() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		assertNotNull(config.getAnalyzerThreadExecutor());
		assertNotNull(config.getRequestController());
	}

	@Test
	public void setRunningTrueReadsSettingsAndCreatesExecutor() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap.put(Setting.Item.NUMBER_OF_THREADS.toString(), "2");

		config.setRunning(true);
		assertTrue(config.isRunning());
	}

	@Test
	public void setRunningFalseShutsDownExecutorAndResetsState() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.setRunning(true);
		config.setRunning(false);
		assertFalse(config.isRunning());
	}

	@Test
	public void promptsForInputAffectsThreadPoolSize() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		Token token = new TokenBuilder().setName("csrf").setIsPromptForInput(true).build();
		Session session = makeSession("prompt");
		session.setTokens(new ArrayList<>(java.util.Collections.singletonList(token)));

		config.addSession(session);
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		((StubMontoyaApi) AuthAnalyzerExtension.api).preferencesMap
				.put(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString(), "true");

		config.setRunning(true);
		assertTrue(config.isRunning());
		assertEquals(1, config.getAnalyzerThreadExecutor().getMaximumPoolSize());
	}

	@Test
	public void sessionsAddedFromMultipleThreadsAllPresent() throws InterruptedException {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		int threadCount = 8;
		int sessionsPerThread = 25;
		CountDownLatch start = new CountDownLatch(1);
		List<Thread> workers = new ArrayList<>();
		for (int i = 0; i < threadCount; i++) {
			int index = i;
			workers.add(new Thread(() -> {
				try {
					start.await();
					for (int j = 0; j < sessionsPerThread; j++) {
						config.addSession(makeSession("session-" + index + "-" + j));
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
		assertEquals(threadCount * sessionsPerThread, config.getSessions().size());
	}

	@Test
	public void setDerivationForSimilarStatusClampsToPercentRange() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.setDerivationForSimilarStatus(0);
		assertEquals(1, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(200);
		assertEquals(100, config.getDerivationForSimilarStatus());
		config.setDerivationForSimilarStatus(5);
		assertEquals(5, config.getDerivationForSimilarStatus());
	}

	@Test
	public void similarLengthRangeUsesPercentDirectly() {
		assertEquals(510L, CurrentConfig.similarLengthRange(1000, 51));
		assertEquals(340L, CurrentConfig.similarLengthRange(1000, 34));
		assertEquals(990L, CurrentConfig.similarLengthRange(1000, 99));
		assertEquals(5L, CurrentConfig.similarLengthRange(100, 5));
		assertEquals(1L, CurrentConfig.similarLengthRange(20, 5));
		assertEquals(0L, CurrentConfig.similarLengthRange(0, 50));
		assertEquals(30_000_000L, CurrentConfig.similarLengthRange(30_000_000, 100));
	}

	@Test
	public void setRunningTrueTwiceShutsDownPreviousExecutor() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.setRunning(true);
		java.util.concurrent.ExecutorService first = config.getAnalyzerThreadExecutor();
		config.setRunning(true);
		assertTrue(first.isShutdown());
		assertNotSame(first, config.getAnalyzerThreadExecutor());
		assertTrue(config.isRunning());
	}

	@Test
	public void performAuthAnalyzerRequestAfterShutdownDoesNotThrow() {
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.setRunning(true);
		config.setRunning(false);
		// Executor is shut down; the call must be dropped, not throw
		// RejectedExecutionException into the Burp handler thread.
		config.performAuthAnalyzerRequest(null);
	}

}
