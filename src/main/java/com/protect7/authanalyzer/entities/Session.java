package com.protect7.authanalyzer.entities;

import java.net.URI;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import com.google.gson.ExclusionStrategy;
import com.google.gson.FieldAttributes;
import com.protect7.authanalyzer.gui.entity.StatusPanel;

/**
 * This Entity holds a session.
 */
public class Session {

	private final String name;
	// Can be updated from the GUI thread (e.g. PwnFox auto session) while requests
	// are processed
	private volatile String headersToReplace;
	private volatile String headersToRemove;
	private volatile boolean removeHeaders;
	private volatile boolean filterRequestsWithSameHeader;
	private volatile boolean restrictToScope = false;
	private volatile boolean testCors = false;
	private volatile boolean addIfMissing = false;
	private volatile URI scopeUrl;
	private volatile int tabbedPaneRequestIndex;
	private volatile int tabbedPaneResponseIndex;
	private final Map<Integer, AnalyzerRequestResponse> requestResponseMap = new ConcurrentHashMap<>();
	private volatile List<Token> tokens = new CopyOnWriteArrayList<>();
	private volatile List<MatchAndReplace> matchAndReplaceList = new CopyOnWriteArrayList<>();
	private final StatusPanel statusPanel;
	private volatile boolean disabled = false;
	private volatile boolean manualOverride = false;

	public Session(String name, String headersToReplace, boolean removeHeaders, String headersToRemove,
			boolean filterRequestsWithSameHeader, boolean restrictToScope, URI scopeUrl, boolean testCors,
			List<Token> tokens, List<MatchAndReplace> matchAndReplaceList, StatusPanel statusPanel) {
		this.name = name;
		this.removeHeaders = removeHeaders;
		this.headersToReplace = headersToReplace;
		this.filterRequestsWithSameHeader = filterRequestsWithSameHeader;
		this.setRestrictToScope(restrictToScope);
		this.setTestCors(testCors);
		this.headersToRemove = headersToRemove;
		this.setScopeUrl(scopeUrl);
		this.setTokens(tokens);
		this.setMatchAndReplaceList(matchAndReplaceList);
		this.statusPanel = statusPanel;
	}

	public String getName() {
		return name;
	}

	public String getHeadersToReplace() {
		return headersToReplace;
	}

	public void setHeadersToReplace(String headersToReplace) {
		this.headersToReplace = headersToReplace;
	}

	public Map<Integer, AnalyzerRequestResponse> getRequestResponseMap() {
		return requestResponseMap;
	}

	public void putRequestResponse(int key, AnalyzerRequestResponse requestResponse) {
		requestResponseMap.put(key, requestResponse);
	}

	public void clearRequestResponseMap() {
		requestResponseMap.clear();
	}

	public int getTabbedPaneRequestIndex() {
		return tabbedPaneRequestIndex;
	}

	public void setTabbedPaneRequestIndex(int tabbedPaneRequestIndex) {
		this.tabbedPaneRequestIndex = tabbedPaneRequestIndex;
	}

	public int getTabbedPaneResponseIndex() {
		return tabbedPaneResponseIndex;
	}

	public void setTabbedPaneResponseIndex(int tabbedPaneResponseIndex) {
		this.tabbedPaneResponseIndex = tabbedPaneResponseIndex;
	}

	public boolean isFilterRequestsWithSameHeader() {
		return filterRequestsWithSameHeader;
	}

	public void setFilterRequestsWithSameHeader(boolean filterRequestsWithSameHeader) {
		this.filterRequestsWithSameHeader = filterRequestsWithSameHeader;
	}

	public StatusPanel getStatusPanel() {
		return statusPanel;
	}

	/**
	 * True when the session is disabled (no requests are made for it). Not
	 * persisted.
	 */
	public boolean isDisabled() {
		return disabled;
	}

	public void setDisabled(boolean disabled) {
		this.disabled = disabled;
	}

	/**
	 * True when an auto tab ({@code unauth}/{@code invalid}) has been edited by the
	 * user and must no longer be regenerated from the registry.
	 */
	public boolean isManualOverride() {
		return manualOverride;
	}

	public void setManualOverride(boolean manualOverride) {
		this.manualOverride = manualOverride;
	}

	public List<Token> getTokens() {
		return Collections.unmodifiableList(tokens);
	}

	public void setTokens(List<Token> tokens) {
		this.tokens = tokens == null ? new CopyOnWriteArrayList<>() : new CopyOnWriteArrayList<>(tokens);
	}

	public ExclusionStrategy getExclusionStrategy() {
		ExclusionStrategy strategy = new ExclusionStrategy() {

			@Override
			public boolean shouldSkipField(FieldAttributes field) {
				if (field.getDeclaringClass() == Session.class && field.getName().equals("tabbedPaneRequestIndex")) {
					return true;
				}
				if (field.getDeclaringClass() == Session.class && field.getName().equals("tabbedPaneResponseIndex")) {
					return true;
				}
				if (field.getDeclaringClass() == Session.class && field.getName().equals("requestResponseMap")) {
					return true;
				}
				if (field.getDeclaringClass() == Session.class && field.getName().equals("statusPanel")) {
					return true;
				}
				if (field.getDeclaringClass() == Session.class && field.getName().equals("disabled")) {
					return true;
				}
				if (field.getDeclaringClass() == Session.class && field.getName().equals("manualOverride")) {
					return true;
				}
				return field.getDeclaringClass() == Token.class && field.getName().equals("requestResponse");
			}

			@Override
			public boolean shouldSkipClass(Class<?> clazz) {
				return false;
			}
		};
		return strategy;
	}

	public boolean isRestrictToScope() {
		return restrictToScope;
	}

	public void setRestrictToScope(boolean restrictToScope) {
		this.restrictToScope = restrictToScope;
	}

	public URI getScopeUrl() {
		return scopeUrl;
	}

	public void setScopeUrl(URI scopeUrl) {
		this.scopeUrl = scopeUrl;
	}

	public Token getTokenByName(String tokenName) {
		for (Token token : tokens) {
			if (token.getName().equals(tokenName)) {
				return token;
			}
		}
		return null;
	}

	public boolean isRemoveHeaders() {
		return removeHeaders;
	}

	public void setRemoveHeaders(boolean removeHeaders) {
		this.removeHeaders = removeHeaders;
	}

	public String getHeadersToRemove() {
		return headersToRemove;
	}

	public void setHeadersToRemove(String headersToRemove) {
		this.headersToRemove = headersToRemove;
	}

	public boolean isTestCors() {
		return testCors;
	}

	public void setTestCors(boolean testCors) {
		this.testCors = testCors;
	}

	/**
	 * True when headers/cookies in {@code headersToReplace} that are absent from a
	 * request should be added instead of only being replaced when present.
	 */
	public boolean isAddIfMissing() {
		return addIfMissing;
	}

	public void setAddIfMissing(boolean addIfMissing) {
		this.addIfMissing = addIfMissing;
	}

	public List<MatchAndReplace> getMatchAndReplaceList() {
		return Collections.unmodifiableList(matchAndReplaceList);
	}

	public void setMatchAndReplaceList(List<MatchAndReplace> matchAndReplaceList) {
		this.matchAndReplaceList = matchAndReplaceList == null
				? new CopyOnWriteArrayList<>()
				: new CopyOnWriteArrayList<>(matchAndReplaceList);
	}
}
