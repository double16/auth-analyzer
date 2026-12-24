package com.protect7.authanalyzer.util;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.SwingUtilities;
import com.protect7.authanalyzer.controller.RequestController;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.gui.util.RequestTableModel;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.message.HttpRequestResponse;

public class CurrentConfig {

	private static CurrentConfig mInstance = new CurrentConfig();
	// private final String[] patternsStatic = {"token", "code", "user", "mail",
	// "pass", "key", "csrf", "xsrf"};
	// private final String[] patternsDynamic = {"viewstate", "eventvalidation"};
	private final int POOL_SIZE_MIN = 1;
	private final RequestController requestController = new RequestController();
	private volatile ThreadPoolExecutor analyzerThreadExecutor = (ThreadPoolExecutor) Executors
			.newFixedThreadPool(POOL_SIZE_MIN);
	private final CopyOnWriteArrayList<RequestFilter> requestFilterList = new CopyOnWriteArrayList<>();
	private final CopyOnWriteArrayList<Session> sessions = new CopyOnWriteArrayList<>();
	private volatile RequestTableModel tableModel = null;
	private volatile boolean running = false;
	private volatile boolean dropOriginal = false;
	private final AtomicInteger mapId = new AtomicInteger(0);
	private volatile boolean respectResponseCodeForSameStatus = true;
	private volatile boolean respectResponseCodeForSimilarStatus = true;
	private volatile int deviationForSimilarStatus = 5;
	private volatile long delayBetweenRequestsInMilliseconds = 0;

	private CurrentConfig() {
	}

	public void performAuthAnalyzerRequest(HttpRequestResponse messageInfo) {
		try {
			executeAnalysis(messageInfo);
		} catch (RejectedExecutionException e) {
			// The pool was shut down between the caller's isRunning() check and
			// here (e.g. pause/stop raced the handler); drop instead of failing
			// the Burp handler thread.
			updatePendingRequestsAsync(0);
		}
	}

	private void executeAnalysis(HttpRequestResponse messageInfo) {
		analyzerThreadExecutor.execute(() -> {
			updatePendingRequestsAsync(analyzerThreadExecutor.getQueue().size());
			getRequestController().analyze(messageInfo);
			try {
				Thread.sleep(delayBetweenRequestsInMilliseconds);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		});
		updatePendingRequestsAsync(analyzerThreadExecutor.getQueue().size());
	}

	private void updatePendingRequestsAsync(int amountOfPendingRequests) {
		SwingUtilities.invokeLater(() -> {
			MainPanel mainPanel = AuthAnalyzerExtension.mainPanel;
			if (mainPanel != null) {
				mainPanel.getCenterPanel().updateAmountOfPendingRequests(amountOfPendingRequests);
			}
		});
	}

	public static CurrentConfig getCurrentConfig() {
		return mInstance;
	}

	public void addRequestFilter(RequestFilter requestFilter) {
		getRequestFilterList().add(requestFilter);
	}

	public boolean isRunning() {
		return running;
	}

	public void setRunning(boolean running) {
		if (running) {
			respectResponseCodeForSameStatus = Setting.getValueAsBoolean(Setting.Item.STATUS_SAME_RESPONSE_CODE);
			respectResponseCodeForSimilarStatus = Setting.getValueAsBoolean(Setting.Item.STATUS_SIMILAR_RESPONSE_CODE);
			setDerivationForSimilarStatus(Setting.getValueAsInteger(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH));
			delayBetweenRequestsInMilliseconds = Math.max(0,
					Setting.getValueAsInteger(Setting.Item.DELAY_BETWEEN_REQUESTS));
			// Never leak a previous pool when setRunning(true) is called twice.
			analyzerThreadExecutor.shutdownNow();
			if (hasPromptForInput() && Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)) {
				// Set POOL Size to 1 --> if prompt for input dialog appears no further requests
				// will be repeated until dialog is closed
				analyzerThreadExecutor = (ThreadPoolExecutor) Executors.newFixedThreadPool(POOL_SIZE_MIN);
			} else {
				int numberOfThreads = Math.max(POOL_SIZE_MIN,
						Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS));
				analyzerThreadExecutor = (ThreadPoolExecutor) Executors.newFixedThreadPool(numberOfThreads);
			}
		} else {
			analyzerThreadExecutor.shutdownNow();
			updatePendingRequestsAsync(0);
		}
		this.running = running;
	}

	private boolean hasPromptForInput() {
		for (Session session : sessions) {
			for (Token token : session.getTokens()) {
				if (token.isPromptForInput()) {
					return true;
				}
			}
		}
		return false;
	}

	public List<RequestFilter> getRequestFilterList() {
		return requestFilterList;
	}

	public RequestFilter getRequestFilterAt(int index) {
		return requestFilterList.get(index);
	}

	public List<Session> getSessions() {
		return sessions;
	}

	public void addSession(Session session) {
		sessions.add(session);
	}

	public void clearSessionList() {
		sessions.clear();
	}

	public int getNextMapId() {
		return mapId.incrementAndGet();
	}

	public void setDropOriginal(boolean dropOriginal) {
		this.dropOriginal = dropOriginal;
	}

	public boolean isDropOriginal() {
		return dropOriginal;
	}

	// Returns session with corresponding name. Returns null if session not exists
	public Session getSessionByName(String name) {
		for (Session session : sessions) {
			if (session.getName().equals(name)) {
				return session;
			}
		}
		return null;
	}

	public RequestTableModel getTableModel() {
		return tableModel;
	}

	public void setTableModel(RequestTableModel tableModel) {
		this.tableModel = tableModel;
	}

	public void clearSessionRequestMaps() {
		for (Session session : getSessions()) {
			session.clearRequestResponseMap();
		}
	}

	public ThreadPoolExecutor getAnalyzerThreadExecutor() {
		return analyzerThreadExecutor;
	}

	public RequestController getRequestController() {
		return requestController;
	}

	public boolean isRespectResponseCodeForSameStatus() {
		return respectResponseCodeForSameStatus;
	}

	public void setRespectResponseCodeForSameStatus(boolean respectResponseCodeForSameStatus) {
		this.respectResponseCodeForSameStatus = respectResponseCodeForSameStatus;
	}

	public boolean isRespectResponseCodeForSimilarStatus() {
		return respectResponseCodeForSimilarStatus;
	}

	public void setRespectResponseCodeForSimilarFlag(boolean respectResponseCodeForSimilarStatus) {
		this.respectResponseCodeForSimilarStatus = respectResponseCodeForSimilarStatus;
	}

	public int getDerivationForSimilarStatus() {
		return deviationForSimilarStatus;
	}

	public void setDerivationForSimilarStatus(int derivationForSimilarStatus) {
		// Keep the percent in 1..100 so the similar-status range calculation
		// (100 / deviation) can never divide by zero.
		this.deviationForSimilarStatus = Math.max(1, Math.min(100, derivationForSimilarStatus));
	}

	/**
	 * Length range (in bytes) considered "similar" for a response of
	 * {@code originalLength} at {@code deviationPercent} percent. Computed as
	 * {@code originalLength * deviationPercent / 100}; the previous
	 * {@code originalLength / (100 / deviationPercent)} form truncated the divisor
	 * first, inflating the range badly above 33% (e.g. 51% became a 100% range).
	 */
	public static long similarLengthRange(int originalLength, int deviationPercent) {
		if (originalLength <= 0) {
			return 0;
		}
		int clamped = Math.max(1, Math.min(100, deviationPercent));
		return (long) originalLength * clamped / 100;
	}
}
