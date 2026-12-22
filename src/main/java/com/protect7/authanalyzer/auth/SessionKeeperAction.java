package com.protect7.authanalyzer.auth;

import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Session-handling action that injects current auth material into the base
 * request.
 */
public class SessionKeeperAction implements SessionHandlingAction {

	private final SessionRegistry registry;

	public SessionKeeperAction() {
		this(SessionRegistry.getInstance());
	}

	public SessionKeeperAction(SessionRegistry registry) {
		if (registry == null) {
			throw new IllegalArgumentException("Registry must not be null");
		}
		this.registry = registry;
	}

	@Override
	public String name() {
		return "Auth Analyzer: keep session valid";
	}

	@Override
	public ActionResult performAction(SessionHandlingActionData actionData) {
		if (actionData == null || actionData.request() == null) {
			return ActionResult.actionResult(actionData == null ? null : actionData.request());
		}
		try {
			HttpRequest rewritten = SessionKeeperRewriter.rewrite(registry, actionData.request());
			return ActionResult.actionResult(rewritten);
		} catch (Exception e) {
			return ActionResult.actionResult(actionData.request());
		}
	}
}
