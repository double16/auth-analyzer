package com.protect7.authanalyzer.auth;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Applies refreshed auth material to a request: headers and cookies are
 * replaced only when already present; absent auth material is never added.
 */
public final class AuthRequestRewriter {

	private AuthRequestRewriter() {
	}

	public static HttpRequest apply(HttpRequest request, AuthMaterial material) {
		if (request == null || material == null) {
			return request;
		}
		HttpRequest result = request;
		result = applyLocated(result, material.getAuthLocatedToken());
		if (material.getRefreshLocatedToken().isPresent()) {
			result = applyLocated(result, material.getRefreshLocatedToken().get());
		}
		if (material.getCsrfHeaderToken().isPresent()) {
			result = applyLocated(result, material.getCsrfHeaderToken().get());
		}
		if (material.getCsrfCookieToken().isPresent()) {
			result = applyLocated(result, material.getCsrfCookieToken().get());
		}
		for (LocatedToken additional : material.getAdditionalTokens()) {
			result = applyLocated(result, additional);
		}
		return result;
	}

	private static HttpRequest applyLocated(HttpRequest request, LocatedToken token) {
		if (token.kind() == LocatedToken.Kind.HEADER) {
			if (!request.hasHeader(token.name())) {
				return request;
			}
			String value = token.bearerExpected() ? "Bearer " + token.value() : token.value();
			return request.withUpdatedHeader(token.name(), value);
		}
		return applyCookie(request, token.name(), token.value());
	}

	static HttpRequest applyCookie(HttpRequest request, String name, String value) {
		Map<String, String> cookies = new LinkedHashMap<>();
		List<String> order = new ArrayList<>();
		for (HttpHeader header : request.headers()) {
			if (header != null && "Cookie".equalsIgnoreCase(header.name()) && header.value() != null) {
				for (String pair : header.value().split(";")) {
					int eq = pair.indexOf('=');
					if (eq > 0) {
						String cookieName = pair.substring(0, eq).trim();
						if (!order.contains(cookieName)) {
							order.add(cookieName);
						}
						cookies.put(cookieName, pair.substring(eq + 1).trim());
					}
				}
			}
		}
		if (!order.contains(name)) {
			return request;
		}
		cookies.put(name, value);
		StringBuilder merged = new StringBuilder();
		for (String cookieName : order) {
			if (!merged.isEmpty()) {
				merged.append("; ");
			}
			merged.append(cookieName).append('=').append(cookies.get(cookieName));
		}
		HttpRequest without = request.withRemovedHeader("Cookie");
		return merged.isEmpty() ? without : without.withAddedHeader("Cookie", merged.toString());
	}
}
