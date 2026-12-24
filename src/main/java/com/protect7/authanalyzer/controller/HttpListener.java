package com.protect7.authanalyzer.controller;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.auth.AffectedToolSettings;
import com.protect7.authanalyzer.auth.AuthRefreshCoordinator;
import com.protect7.authanalyzer.auth.RefreshEndpointMatcher;
import com.protect7.authanalyzer.auth.SessionKeeperRewriter;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.util.CurrentConfig;

public class HttpListener implements HttpHandler, ProxyRequestHandler {

	private final CurrentConfig config = CurrentConfig.getCurrentConfig();
	private final PwnFoxController pwnFoxController = new PwnFoxController();
	private final SessionRegistry registry = SessionRegistry.getInstance();
	private final AuthRefreshCoordinator refreshCoordinator = new AuthRefreshCoordinator(registry,
			registry::getProvider, request -> AuthAnalyzerExtension.api.http().sendRequest(request),
			registry.getHistory());

	@Override
	public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
		if (request.toolSource() != null && request.toolSource().toolType() == ToolType.PROXY) {
			// Only proxy requests, otherwise the repeated requests of the Auth Analyzer
			// would overwrite the sessions
			pwnFoxController.process(request);
		}
		if (request.toolSource() != null && AffectedToolSettings.isEnabled(request.toolSource().toolType())) {
			try {
				// Proactively refresh an expiring JWT before rewriting, so the
				// rewrite injects the refreshed material. No-op when disabled.
				refreshCoordinator.refreshExpiringForRequest(request, request.toolSource().toolType());
				HttpRequest rewritten = SessionKeeperRewriter.rewrite(registry, request);
				if (rewritten != request) {
					return RequestToBeSentAction.continueWith(rewritten);
				}
			} catch (Exception e) {
				AuthAnalyzerExtension.api.logging().logToError("Session keeper rewrite failed: " + e.getMessage());
			}
		}
		return RequestToBeSentAction.continueWith(request);
	}

	@Override
	public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
		if (response == null) {
			return ResponseReceivedAction.continueWith(response);
		}
		HttpResponse effectiveResponse = response;
		HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(response.initiatingRequest(), response);
		// Unauthorized detection: refresh auth + CSRF and retry once (proxy and
		// analyzer replay both observe the original response here). No-op for
		// flows without refresh support and for refresh endpoints themselves.
		ToolType responseToolType = response.toolSource() != null ? response.toolSource().toolType() : null;
		try {
			effectiveResponse = refreshCoordinator.handleUnauthorized(message, responseToolType);
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging().logToError("Auth refresh failed: " + e.getMessage());
		}
		if (effectiveResponse != response) {
			message = HttpRequestResponse.httpRequestResponse(response.initiatingRequest(), effectiveResponse);
		}
		if (response.toolSource() != null && response.toolSource().toolType() == ToolType.PROXY) {
			// Watch proxy traffic to extract auth sessions - independent of whether the
			// analyzer is running.
			try {
				registry.processMessage(message);
			} catch (Exception e) {
				// Session extraction is best-effort and must never break message handling
				AuthAnalyzerExtension.api.logging().logToError("Session extraction failed: " + e.getMessage());
			}
		}
		if (config.isRunning() && responseToolType != null) {
			if (!isFiltered(responseToolType, message)) {
				config.performAuthAnalyzerRequest(message);
			}
		}
		return ResponseReceivedAction.continueWith(effectiveResponse);
	}

	@Override
	public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
		return ProxyRequestReceivedAction.continueWith(request);
	}

	@Override
	public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
		// Refresh endpoints are never replayed by the Analyzer (see
		// RequestController), so the original must not be dropped either.
		if (config.isRunning() && config.isDropOriginal()
				&& !RefreshEndpointMatcher.isRefreshEndpoint(registry.getProvider(), request)) {
			HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, null);
			if (!isFiltered(ToolType.PROXY, message)) {
				config.performAuthAnalyzerRequest(message);
				return ProxyRequestToBeSentAction.drop();
			}
		}
		return ProxyRequestToBeSentAction.continueWith(request);
	}

	private boolean isFiltered(ToolType toolType, HttpRequestResponse message) {
		HttpRequest request = message.request();
		HttpResponse response = message.response();
		for (int i = 0; i < config.getRequestFilterList().size(); i++) {
			RequestFilter filter = config.getRequestFilterAt(i);
			if (filter.filterRequest(toolType, request, response)) {
				return true;
			}
		}
		return false;
	}
}
