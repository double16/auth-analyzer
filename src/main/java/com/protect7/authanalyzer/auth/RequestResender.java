package com.protect7.authanalyzer.auth;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Resends a rebuilt request once (used by the unauthorized-refresh
 * coordinator).
 */
public interface RequestResender {
	HttpRequestResponse send(HttpRequest request);
}
