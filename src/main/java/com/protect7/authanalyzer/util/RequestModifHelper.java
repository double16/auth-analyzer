package com.protect7.authanalyzer.util;

import java.awt.Component;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import javax.swing.JOptionPane;
import javax.swing.JTextArea;

import com.google.gson.*;
import com.google.gson.stream.JsonReader;
import com.protect7.authanalyzer.auth.AutoTabTitles;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.entities.TokenPriority;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;

public class RequestModifHelper {

	// Burp API has a limitation where updateParameter() fails for parameter values
	// longer than ~420 characters
	// For such cases, we need to manually manipulate the request instead of using
	// the Burp API
	private static final int BURP_API_MAX_PARAM_LENGTH = 420;

	public static List<String> getModifiedHeaders(List<String> currentHeaders, Session session) {
		// Work on a copy so the caller's list is never mutated as a side effect.
		List<String> headers = new ArrayList<>(currentHeaders);
		// Check for Parameter Replacement in Path
		replaceParamInPath(headers, session);

		if (session.isTestCors()) {
			setOptionsMethod(headers);
		}

		if (session.isRemoveHeaders()) {
			String[] headersToRemoveSplit = session.getHeadersToRemove().replace("\r", "").split("\n");
			removeCookies(headers, headersToRemoveSplit);
			Iterator<String> iterator = headers.iterator();
			while (iterator.hasNext()) {
				String header = iterator.next();
				int colonIndex = header.indexOf(':');
				if (colonIndex <= 0 || headerName(header).equalsIgnoreCase("Cookie")) {
					continue;
				}
				for (String s : headersToRemoveSplit) {
					String removeName = s.split(":", 2)[0].trim();
					if (!removeName.isEmpty() && !removeName.equalsIgnoreCase("Cookie")
							&& headerName(header).equalsIgnoreCase(removeName)) {
						iterator.remove();
						break;
					}
				}
			}
		}
		Map<String, List<String>> headersByKey = new LinkedHashMap<>();
		List<String> cookieLines = new ArrayList<>();
		for (String headerToReplace : getHeaderToReplaceList(session)) {
			int keyIndex = headerToReplace.indexOf(":");
			if (keyIndex != -1) {
				String headerName = headerToReplace.substring(0, keyIndex).trim();
				if (headerName.equalsIgnoreCase("Cookie")) {
					cookieLines.add(headerToReplace);
				} else if (!headerName.isEmpty()) {
					// Group case-insensitively: HTTP header names are case-insensitive,
					// so "Authorization:" and "authorization:" are the same header.
					headersByKey.computeIfAbsent(headerName.toLowerCase(Locale.ROOT), key -> new ArrayList<>())
							.add(headerToReplace);
				}
			}
		}
		if (!cookieLines.isEmpty()) {
			mergeCookieHeaders(headers, cookieLines, session.isAddIfMissing());
		}
		// Matching existing headers are replaced in order. With Add if Missing,
		// remaining configured lines are appended; without it they (and lines for
		// absent headers) are dropped.
		for (Map.Entry<String, List<String>> entry : headersByKey.entrySet()) {
			String headerName = entry.getKey();
			List<String> lines = entry.getValue();
			List<Integer> existingIndices = new ArrayList<>();
			for (int i = 0; i < headers.size(); i++) {
				int colonIndex = headers.get(i).indexOf(':');
				if (colonIndex > 0 && headers.get(i).substring(0, colonIndex).trim().equalsIgnoreCase(headerName)) {
					existingIndices.add(i);
				}
			}
			int replacementCount = Math.min(existingIndices.size(), lines.size());
			for (int j = 0; j < replacementCount; j++) {
				headers.set(existingIndices.get(j), lines.get(j));
			}
			if (session.isAddIfMissing()) {
				for (int j = replacementCount; j < lines.size(); j++) {
					headers.add(lines.get(j));
				}
			}
		}
		adjustCsrfForAutoTab(headers, session);
		return headers;
	}

	/**
	 * Applies {@code Cookie} lines from a Headers-to-Remove list. A bare
	 * {@code Cookie:} line removes the whole {@code Cookie} header; a line naming
	 * one or more cookies ({@code Cookie: name} or {@code Cookie: name=value},
	 * semicolon-separated) removes only those cookies, preserving every other
	 * cookie and dropping the header if none remain.
	 */
	private static void removeCookies(List<String> headers, String[] headersToRemoveSplit) {
		boolean removeWholeCookieHeader = false;
		Set<String> cookieNamesToRemove = new HashSet<>();
		for (String line : headersToRemoveSplit) {
			int colonIndex = line.indexOf(':');
			if (colonIndex == -1 || !headerName(line).equalsIgnoreCase("Cookie")) {
				continue;
			}
			String remainder = line.substring(colonIndex + 1).trim();
			if (remainder.isEmpty()) {
				removeWholeCookieHeader = true;
				continue;
			}
			for (String part : remainder.split(";")) {
				String name = part.split("=", 2)[0].trim();
				if (!name.isEmpty()) {
					cookieNamesToRemove.add(name.toLowerCase(Locale.ROOT));
				}
			}
		}
		if (removeWholeCookieHeader) {
			headers.removeIf(header -> header.indexOf(':') > 0 && headerName(header).equalsIgnoreCase("Cookie"));
			return;
		}
		if (cookieNamesToRemove.isEmpty()) {
			return;
		}
		for (int i = 0; i < headers.size(); i++) {
			String header = headers.get(i);
			int colonIndex = header.indexOf(':');
			if (colonIndex <= 0 || !headerName(header).equalsIgnoreCase("Cookie")) {
				continue;
			}
			List<String> remaining = new ArrayList<>();
			for (String part : header.substring(colonIndex + 1).split(";")) {
				String segment = part.trim();
				if (!segment.isEmpty()
						&& !cookieNamesToRemove.contains(segment.split("=", 2)[0].trim().toLowerCase(Locale.ROOT))) {
					remaining.add(segment);
				}
			}
			if (remaining.isEmpty()) {
				headers.remove(i);
				i--;
			} else {
				headers.set(i, "Cookie: " + String.join("; ", remaining));
			}
		}
	}

	private static String headerName(String header) {
		int colonIndex = header.indexOf(':');
		return colonIndex == -1 ? header.trim() : header.substring(0, colonIndex).trim();
	}

	/**
	 * Supplements the tab text for the auto-managed {@code unauth} and
	 * {@code invalid} tabs: any header or cookie whose name matches a CSRF name
	 * fragment (e.g. CSRF/XSRF) in the request actually being replayed is removed
	 * (unauth) or replaced with {@code X} (invalid), even if that name has not been
	 * discovered in a session yet. Configured sources are already handled by the
	 * tab text; custom sessions are untouched.
	 */
	private static void adjustCsrfForAutoTab(List<String> headers, Session session) {
		boolean unauth = AutoTabTitles.UNAUTH.equals(session.getName());
		boolean invalid = AutoTabTitles.INVALID.equals(session.getName());
		if ((!unauth && !invalid) || session.isManualOverride()) {
			return;
		}
		List<String> fragments = SessionRegistry.getInstance().getProvider().csrfNameFragments();
		if (fragments == null || fragments.isEmpty()) {
			return;
		}
		for (int i = 0; i < headers.size(); i++) {
			String header = headers.get(i);
			int keyIndex = header.indexOf(':');
			if (keyIndex <= 0) {
				continue;
			}
			String name = header.substring(0, keyIndex).trim();
			if (name.equalsIgnoreCase("Cookie") || !matchesCsrfName(name, fragments)) {
				continue;
			}
			if (unauth) {
				headers.remove(i);
				i--;
			} else {
				headers.set(i, name + ": X");
			}
		}
		List<String> csrfCookieNames = new ArrayList<>();
		for (String header : headers) {
			int keyIndex = header.indexOf(':');
			if (keyIndex == -1 || !header.substring(0, keyIndex).trim().equalsIgnoreCase("Cookie")) {
				continue;
			}
			for (String part : header.substring(keyIndex + 1).split(";")) {
				String segment = part.trim();
				int valueIndex = segment.indexOf('=');
				String name = (valueIndex == -1 ? segment : segment.substring(0, valueIndex)).trim();
				if (name.isEmpty() || !matchesCsrfName(name, fragments)
						|| csrfCookieNames.stream().anyMatch(existing -> existing.equalsIgnoreCase(name))) {
					continue;
				}
				csrfCookieNames.add(name);
			}
		}
		if (!csrfCookieNames.isEmpty()) {
			List<String> cookieLines = new ArrayList<>();
			for (String name : csrfCookieNames) {
				cookieLines.add(unauth ? "Cookie: " + name : "Cookie: " + name + "=X");
			}
			mergeCookieHeaders(headers, cookieLines, session.isAddIfMissing());
		}
	}

	private static boolean matchesCsrfName(String name, List<String> fragments) {
		String lower = name.toLowerCase(Locale.ROOT);
		for (String fragment : fragments) {
			if (lower.contains(fragment.toLowerCase(Locale.ROOT))) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Merges configured cookies into the request's Cookie header(s). Each
	 * configured line is parsed as a semicolon-separated list of cookies
	 * ("name=value" or a bare name, which removes the cookie). Existing cookies
	 * with a configured name are replaced in place and every other cookie is kept
	 * as-is. Configured cookies missing from the request are appended only when
	 * {@code addIfMissing} is set.
	 */
	private static void mergeCookieHeaders(List<String> headers, List<String> cookieLines, boolean addIfMissing) {
		// name -> value; null value marks a configured removal
		Map<String, String> configuredCookies = new LinkedHashMap<>();
		for (String line : cookieLines) {
			int keyIndex = line.indexOf(":");
			String remainder = line.substring(keyIndex + 1).trim();
			for (String part : remainder.split(";")) {
				String segment = part.trim();
				if (segment.isEmpty()) {
					continue;
				}
				int valueIndex = segment.indexOf("=");
				if (valueIndex == -1) {
					configuredCookies.put(segment, null);
				} else {
					String name = segment.substring(0, valueIndex).trim();
					if (!name.isEmpty()) {
						configuredCookies.put(name, segment.substring(valueIndex + 1).trim());
					}
				}
			}
		}
		if (configuredCookies.isEmpty()) {
			return;
		}

		// Collect existing cookie segments and the indices of the existing Cookie
		// header lines
		List<List<String>> existingSegments = new ArrayList<>();
		List<Integer> cookieHeaderIndices = new ArrayList<>();
		for (int i = 0; i < headers.size(); i++) {
			String header = headers.get(i);
			int keyIndex = header.indexOf(":");
			if (keyIndex != -1 && header.substring(0, keyIndex).trim().equalsIgnoreCase("Cookie")) {
				cookieHeaderIndices.add(i);
				List<String> lineSegments = new ArrayList<>();
				for (String part : header.substring(keyIndex + 1).split(";")) {
					String segment = part.trim();
					if (!segment.isEmpty()) {
						lineSegments.add(segment);
					}
				}
				existingSegments.add(lineSegments);
			}
		}

		List<String> mergedSegments = new ArrayList<>();
		Set<String> consumedNames = new HashSet<>();
		if (cookieHeaderIndices.isEmpty()) {
			if (!addIfMissing) {
				return;
			}
			for (Map.Entry<String, String> entry : configuredCookies.entrySet()) {
				if (entry.getValue() != null) {
					mergedSegments.add(entry.getKey() + "=" + entry.getValue());
				}
			}
			if (!mergedSegments.isEmpty()) {
				headers.add("Cookie: " + String.join("; ", mergedSegments));
			}
			return;
		}
		for (List<String> lineSegments : existingSegments) {
			for (String segment : lineSegments) {
				int valueIndex = segment.indexOf("=");
				String name = valueIndex == -1 ? segment : segment.substring(0, valueIndex).trim();
				if (configuredCookies.containsKey(name)) {
					String configuredValue = configuredCookies.get(name);
					if (!consumedNames.add(name)) {
						// duplicate segment of an already replaced cookie: drop it
						continue;
					}
					if (configuredValue != null) {
						mergedSegments.add(name + "=" + configuredValue);
					}
					// a removal: drop the segment
				} else {
					mergedSegments.add(segment);
				}
			}
		}
		if (addIfMissing) {
			for (Map.Entry<String, String> entry : configuredCookies.entrySet()) {
				if (!consumedNames.contains(entry.getKey()) && entry.getValue() != null) {
					mergedSegments.add(entry.getKey() + "=" + entry.getValue());
				}
			}
		}
		// Remove the old Cookie header lines (from the back to keep indices valid)
		for (int i = cookieHeaderIndices.size() - 1; i >= 0; i--) {
			headers.remove((int) cookieHeaderIndices.get(i));
		}
		if (mergedSegments.isEmpty()) {
			return;
		}
		// Insert the merged Cookie header at the position of the first removed one
		headers.add(cookieHeaderIndices.get(0), "Cookie: " + String.join("; ", mergedSegments));
	}

	private static void replaceParamInPath(List<String> headers, Session session) {
		int paramIndex = headers.getFirst().indexOf("?");
		String pathHeader;
		String appendix = "";
		if (paramIndex != -1) {
			pathHeader = headers.getFirst().substring(0, paramIndex);
			appendix = headers.getFirst().substring(paramIndex);
		} else {
			pathHeader = headers.getFirst();
		}
		for (Token token : session.getTokens()) {
			if (token.getValue() != null && !token.isRemove() && token.doReplaceAtLocation(TokenLocation.PATH)) {
				String tokenInPathName = "/" + token.getName() + "/";
				int startIndex;
				if (token.isCaseSensitiveTokenName()) {
					startIndex = pathHeader.indexOf(tokenInPathName);
				} else {
					startIndex = pathHeader.toLowerCase().indexOf(tokenInPathName.toLowerCase());
				}
				if (startIndex != -1) {
					startIndex = startIndex + tokenInPathName.length();
					int endIndex = 99999;
					String[] delims = {"/", " ", ";"};
					for (String delim : delims) {
						int delimIndex = pathHeader.indexOf(delim, startIndex);
						if (delimIndex != -1 && (delimIndex < endIndex)) {
							endIndex = delimIndex;
						}
					}
					if (endIndex == 99999 && !appendix.isEmpty()) {
						endIndex = pathHeader.length();
					}
					if (endIndex != 99999) {
						pathHeader = pathHeader.substring(0, startIndex) + token.getValue()
								+ pathHeader.substring(endIndex);
						headers.set(0, pathHeader + appendix);
					}
				}
				// Check for URL path parameters (semicolon syntax)
				String urlPathParameter = ";" + token.getName() + "=";
				int startIndex1;
				if (token.isCaseSensitiveTokenName()) {
					startIndex1 = pathHeader.indexOf(urlPathParameter);
				} else {
					startIndex1 = pathHeader.toLowerCase().indexOf(urlPathParameter.toLowerCase());
				}
				if (startIndex1 != -1) {
					startIndex1 = startIndex1 + urlPathParameter.length();
					int endIndex1 = pathHeader.length();
					for (String delim : new String[]{"/", " ", ";"}) {
						int delimIndex = pathHeader.indexOf(delim, startIndex1);
						if (delimIndex != -1 && delimIndex < endIndex1) {
							endIndex1 = delimIndex;
						}
					}
					pathHeader = pathHeader.substring(0, startIndex1) + token.getValue()
							+ pathHeader.substring(endIndex1);
					headers.set(0, pathHeader + appendix);
				}

			}
		}
	}

	private static void setOptionsMethod(List<String> headers) {
		int methodIndex = headers.getFirst().indexOf(" ");
		if (methodIndex != -1) {
			String header = "OPTIONS" + headers.getFirst().substring(methodIndex);
			headers.set(0, header);
		}
	}

	private static List<String> getHeaderToReplaceList(Session session) {
		String[] headersToReplace = session.getHeadersToReplace().replace("\r", "").split("\n");
		List<String> headerToReplaceList = new ArrayList<>();
		for (String headerToReplace : headersToReplace) {
			String[] headerKeyValuePair = headerToReplace.split(":");
			if (headerKeyValuePair.length <= 1) {
				continue;
			}
			for (Token token : session.getTokens()) {
				if (headerToReplace.contains(token.getHeaderInsertionPointName())) {
					int startIndex = headerToReplace.indexOf(token.getHeaderInsertionPointName());
					int closingIndex = headerToReplace.indexOf(Globals.INSERTION_POINT_IDENTIFIER,
							startIndex + Globals.INSERTION_POINT_IDENTIFIER.length());
					int endIndex = closingIndex == -1 ? -1 : closingIndex + Globals.INSERTION_POINT_IDENTIFIER.length();
					if (startIndex != -1 && endIndex != -1 && token.getValue() != null) {
						headerToReplace = headerToReplace.substring(0, startIndex) + token.getValue()
								+ headerToReplace.substring(endIndex);
					}
				}
			}
			headerToReplaceList.add(headerToReplace);
		}
		return headerToReplaceList;
	}

	public static HttpRequest getModifiedRequest(HttpRequest originalRequest, Session session,
			TokenPriority tokenPriority) {
		List<ParsedHttpParameter> originalParameters = originalRequest.parameters();
		String raw = applyMatchesAndReplaces(session, originalRequest);
		HttpRequest request = raw == null
				? originalRequest
				: HttpRequest.httpRequest(originalRequest.httpService(),
						burp.api.montoya.core.ByteArray.byteArray(raw.getBytes(StandardCharsets.UTF_8)));
		for (Token token : session.getTokens()) {
			if (token.getValue() != null || token.isRemove() || token.isPromptForInput()) {
				request = getModifiedRequest(request, originalParameters, session, token, tokenPriority);
			}
		}
		return request;
	}

	private static String replaceAll(String text, String match, String replace) {
		if (match.isEmpty()) {
			return text;
		}
		StringBuilder result = new StringBuilder(text.length() + replace.length());
		int lastIndex = 0;
		int matchIndex = text.indexOf(match, lastIndex);
		while (matchIndex != -1) {
			result.append(text, lastIndex, matchIndex);
			result.append(replace);
			lastIndex = matchIndex + match.length();
			matchIndex = text.indexOf(match, lastIndex);
		}
		result.append(text.substring(lastIndex));
		return result.toString();
	}

	private static String applyMatchesAndReplaces(Session session, HttpRequest request) {
		if (!session.getMatchAndReplaceList().isEmpty()) {
			try {
				String requestAsString = request.toString();
				for (MatchAndReplace matchAndReplace : session.getMatchAndReplaceList()) {
					if (matchAndReplace.regex()) {
						try {
							// Replacement may reference capturing groups via $1, $2, ...
							requestAsString = Pattern.compile(matchAndReplace.match()).matcher(requestAsString)
									.replaceAll(matchAndReplace.replace());
						} catch (Exception ex) {
							AuthAnalyzerExtension.api.logging().logToError("Invalid Match and Replace regex \""
									+ matchAndReplace.match() + "\": " + ex.getMessage());
						}
					} else if (!matchAndReplace.match().isEmpty()) {
						requestAsString = replaceAll(requestAsString, matchAndReplace.match(),
								matchAndReplace.replace());
					}
				}
				return requestAsString;
			} catch (Exception e) {
				AuthAnalyzerExtension.api.logging().logToError("Cannot apply match and replaces");
			}
		}
		return null;
	}

	private static HttpRequest getModifiedRequest(HttpRequest request, List<ParsedHttpParameter> originalParameters,
			Session session, Token token, TokenPriority tokenPriority) {
		HttpRequest modifiedRequest = request;
		boolean tokenExists = false;
		for (ParsedHttpParameter parameter : originalParameters) {
			// check if alias
			boolean isAlias = false;
			String[] aliases = token.getAliases().split(",");
			for (String alias : aliases) {
				if (parameter.name().equals(alias.trim())) {
					isAlias = true;
					break;
				}
			}

			// Wildcard Replace for standard GET and POST if token name equals '*' and has
			// static replace
			if (token.getName().equals("*") && token.isStaticValue() && token.getValue() != null
					&& (parameter.type() == HttpParameterType.URL || parameter.type() == HttpParameterType.BODY)) {
				HttpParameter modifiedParameter = HttpParameter.parameter(parameter.name(), token.getValue(),
						parameter.type());
				modifiedRequest = modifiedRequest.withUpdatedParameters(modifiedParameter);
			}
			// Continue with standard procedure
			if (parameter.name().equals(token.getName()) || parameter.name().equals(token.getUrlEncodedName())
					|| (!token.isCaseSensitiveTokenName() && parameter.name().equalsIgnoreCase(token.getName()))
					|| isAlias) {
				tokenExists = true;
				String paramLocation = null;
				// Helper can only handle URL, COOKIE and BODY Parameters
				if (parameter.type() == HttpParameterType.URL) {
					if (token.doReplaceAtLocation(TokenLocation.URL)) {
						paramLocation = "URL";
					}
				}
				if (parameter.type() == HttpParameterType.COOKIE) {
					if (token.doReplaceAtLocation(TokenLocation.COOKIE)) {
						paramLocation = "Cookie";
					}
				}
				if (parameter.type() == HttpParameterType.BODY) {
					if (token.doReplaceAtLocation(TokenLocation.BODY)) {
						paramLocation = "Body";
					}
				}
				// Handle JSON as well (self implemented --> Burp API update parameter does not
				// work for JSON)
				if (parameter.type() == HttpParameterType.JSON) {
					if (token.doReplaceAtLocation(TokenLocation.JSON)) {
						paramLocation = "Json";
					}
				}
				if (paramLocation != null) {
					if (token.isPromptForInput()) {
						JTextArea message = new JTextArea(Globals.EXTENSION_NAME + "\nEnter Parameter Value\nSession: "
								+ session.getName() + "\nParameter Name: " + token.getName() + "\nParameter Location: "
								+ paramLocation);
						message.setEditable(false);
						String paramValue = showInputDialogOnEDT(session.getStatusPanel(), message);
						token.setValue(paramValue);
						session.getStatusPanel().updateTokenStatus(token);
					}
					if (token.isRemove()) {
						if (parameter.type() == HttpParameterType.JSON) {
							modifiedRequest = getModifiedJsonRequest(modifiedRequest, token);
						} else if (parameter.type() == HttpParameterType.COOKIE) {
							// Use custom cookie handler for removal to avoid any Burp API limitations
							modifiedRequest = getModifiedCookieRequest(modifiedRequest, token);
						} else {
							modifiedRequest = modifiedRequest.withRemovedParameters(parameter);
						}
					} else if (token.getValue() != null) {
						tokenPriority.setPriority(tokenPriority.getPriority() + 1);
						if (parameter.type() == HttpParameterType.JSON) {
							modifiedRequest = getModifiedJsonRequest(modifiedRequest, token);
						} else if (parameter.type() == HttpParameterType.COOKIE
								&& token.getValue().length() > BURP_API_MAX_PARAM_LENGTH) {
							// Use custom cookie handler for values longer than Burp API can handle
							modifiedRequest = getModifiedCookieRequest(modifiedRequest, token);
						} else {
							String parameterValue = token.getValue();
							HttpParameter modifiedParameter = HttpParameter.parameter(parameter.name(), parameterValue,
									parameter.type());
							modifiedRequest = modifiedRequest.withUpdatedParameters(modifiedParameter);
						}
					}
				}
			}
		}
		String trimmedBody = modifiedRequest.bodyToString().trim();
		if (!tokenExists && !token.isAddIfNotExists() && token.doReplaceAtLocation(TokenLocation.JSON)
				&& !"*".equals(token.getName()) && (token.isRemove() || token.getValue() != null)
				&& (trimmedBody.startsWith("{") || trimmedBody.startsWith("["))) {
			// Burp reports no parameter for a JSON field explicitly set to
			// null, so the parameter loop above never sees it. Patch the
			// JSON body directly; getModifiedJsonRequest returns the request
			// unchanged when the body is not JSON or holds no matching field.
			return getModifiedJsonRequest(modifiedRequest, token);
		}
		if (!tokenExists && token.isAddIfNotExists()) {
			if (token.doReplaceAtLocation(TokenLocation.COOKIE)) {
				return getModifiedCookieRequest(modifiedRequest, token);
			}
			// Check type
			ContentType requestType = request.contentType();
			HttpParameterType parameterType = HttpParameterType.URL;
			if (requestType == ContentType.NONE || requestType == ContentType.UNKNOWN) {
				parameterType = HttpParameterType.URL;
			} else if (requestType == ContentType.MULTIPART || requestType == ContentType.URL_ENCODED) {
				parameterType = HttpParameterType.BODY;
			} else if (requestType == ContentType.JSON) {
				return getModifiedJsonRequest(modifiedRequest, token);
			}
			if (token.getValue() == null) {
				// A remove (or value-less) token has nothing to add.
				return modifiedRequest;
			}
			HttpParameter newParameter = HttpParameter.parameter(token.getUrlEncodedName(), token.getValue(),
					parameterType);
			modifiedRequest = modifiedRequest.withAddedParameters(newParameter);
		}
		return modifiedRequest;
	}

	private static HttpRequest getModifiedCookieRequest(HttpRequest request, Token token) {
		if (!token.isRemove() && token.getValue() == null) {
			return request;
		}

		List<String> headers = new ArrayList<>();
		headers.add(request.method() + " " + request.path() + " " + request.httpVersion());
		for (HttpHeader header : request.headers()) {
			headers.add(header.name() + ": " + header.value());
		}
		boolean cookieFound = false;
		boolean alreadyReplaced = false;

		// Modify every Cookie header, not just the first: a second header with
		// the same cookie would otherwise keep the stale value, and a header
		// whose last cookie is removed must disappear instead of being sent
		// as an empty "Cookie: " line.
		for (int i = 0; i < headers.size(); i++) {
			String header = headers.get(i);
			if (!header.toLowerCase().startsWith("cookie:")) {
				continue;
			}
			String cookieHeader = header.substring(header.indexOf(":") + 1).trim();
			List<String> kept = new ArrayList<>();
			for (String cookie : cookieHeader.split(";")) {
				String trimmedCookie = cookie.trim();
				if (trimmedCookie.isEmpty()) {
					continue;
				}
				// Match the cookie name exactly (before the first '='): a prefix
				// match would corrupt a longer cookie such as "sessid" when the
				// token is "sess".
				int nameEnd = trimmedCookie.indexOf('=');
				String cookieName = nameEnd == -1 ? trimmedCookie : trimmedCookie.substring(0, nameEnd).trim();
				boolean matches = cookieName.equals(token.getName()) || cookieName.equals(token.getUrlEncodedName())
						|| (!token.isCaseSensitiveTokenName() && cookieName.equalsIgnoreCase(token.getName()));
				if (matches) {
					cookieFound = true;
					if (!token.isRemove() && !alreadyReplaced) {
						kept.add(token.getName() + "=" + token.getValue());
						alreadyReplaced = true;
					}
				} else {
					kept.add(trimmedCookie);
				}
			}
			if (kept.isEmpty()) {
				headers.remove(i);
				i--;
			} else {
				headers.set(i, "Cookie: " + String.join("; ", kept));
			}
		}

		// If cookie not found and not removing, add it to existing Cookie header or
		// create new one
		if (!cookieFound && !token.isRemove() && token.isAddIfNotExists()) {
			boolean cookieHeaderExists = false;
			for (int i = 0; i < headers.size(); i++) {
				if (headers.get(i).toLowerCase().startsWith("cookie:")) {
					headers.set(i, headers.get(i) + "; " + token.getName() + "=" + token.getValue());
					cookieHeaderExists = true;
					break;
				}
			}
			// If no Cookie header exists, create one
			if (!cookieHeaderExists) {
				headers.add("Cookie: " + token.getName() + "=" + token.getValue());
			}
		}

		// Rebuild the request with modified headers
		String headerBlock = String.join("\r\n", headers);
		byte[] headerBytes = (headerBlock + "\r\n\r\n").getBytes(StandardCharsets.UTF_8);
		byte[] body = request.body().getBytes();
		byte[] messageBytes = new byte[headerBytes.length + body.length];
		System.arraycopy(headerBytes, 0, messageBytes, 0, headerBytes.length);
		System.arraycopy(body, 0, messageBytes, headerBytes.length, body.length);
		return HttpRequest.httpRequest(request.httpService(), ByteArray.byteArray(messageBytes));
	}

	private static String showInputDialogOnEDT(Component parent, Component message) {
		if (java.awt.EventQueue.isDispatchThread()) {
			return JOptionPane.showInputDialog(parent, message);
		}
		String[] result = new String[1];
		try {
			java.awt.EventQueue.invokeAndWait(() -> result[0] = JOptionPane.showInputDialog(parent, message));
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging().logToError("Could not show prompt-for-input dialog: " + e.getMessage());
			return null;
		}
		return result[0];
	}

	private static HttpRequest getModifiedJsonRequest(HttpRequest request, Token token) {
		if (!token.isRemove() && token.getValue() == null) {
			return request;
		}
		JsonElement jsonElement = null;
		try {
			String bodyAsString = request.bodyToString();
			JsonReader reader = new JsonReader(new StringReader(bodyAsString));
			reader.setStrictness(Strictness.LENIENT);
			jsonElement = JsonParser.parseReader(reader);
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging()
					.logToError("Can not parse JSON Request Body. Error Message: " + e.getMessage());
			return request;
		}
		boolean modified = modifyJsonTokenValue(jsonElement, token);
		if (!modified && token.isAddIfNotExists() && !token.isRemove() && token.getValue() != null) {
			addJsonToken(jsonElement, token);
		}
		String jsonBody = jsonElement.toString();
		return request.withBody(jsonBody);
	}

	private static boolean modifyJsonTokenValue(JsonElement jsonElement, Token token) {
		boolean modified = false;
		if (jsonElement.isJsonObject()) {
			JsonObject jsonObject = jsonElement.getAsJsonObject();
			for (Map.Entry<String, JsonElement> entry : new ArrayList<>(jsonObject.entrySet())) {
				// JsonNull is a leaf too: a field explicitly set to null must be
				// replaceable/removable just like a primitive value.
				if (entry.getValue().isJsonPrimitive() || entry.getValue().isJsonNull()) {
					if (entry.getKey().equals(token.getName()) || (!token.isCaseSensitiveTokenName()
							&& entry.getKey().equalsIgnoreCase(token.getName()))) {
						if (token.isRemove()) {
							jsonObject.remove(entry.getKey());
						} else {
							putJsonValue(jsonObject, entry.getKey(), token);
						}
						modified = true;
					}
				} else if (entry.getValue().isJsonArray() || entry.getValue().isJsonObject()) {
					if (modifyJsonTokenValue(entry.getValue(), token)) {
						modified = true;
					}
				}
			}
			return modified;
		}
		if (jsonElement.isJsonArray()) {
			for (JsonElement arrayJsonEl : jsonElement.getAsJsonArray()) {
				if (modifyJsonTokenValue(arrayJsonEl, token)) {
					modified = true;
				}
			}
			return modified;
		}
		return false;
	}

	private static void addJsonToken(JsonElement jsonElement, Token token) {
		if (jsonElement.isJsonObject()) {
			putJsonValue(jsonElement.getAsJsonObject(), token.getName(), token);
		}
	}

	private static void putJsonValue(JsonObject jsonObject, String key, Token token) {
		if (token.getValue().equalsIgnoreCase("true") || token.getValue().equalsIgnoreCase("false")) {
			jsonObject.addProperty(key, Boolean.parseBoolean(token.getValue().toLowerCase()));
		} else if (token.getValue().equalsIgnoreCase("null")) {
			jsonObject.add(key, JsonNull.INSTANCE);
		} else if (isInteger(token.getValue())) {
			addIntegerValue(jsonObject, key, token.getValue());
		} else {
			jsonObject.addProperty(key, token.getValue());
		}
	}

	private static void addIntegerValue(JsonObject jsonObject, String key, String value) {
		try {
			jsonObject.addProperty(key, Integer.parseInt(value));
		} catch (NumberFormatException overflow) {
			// Fits a long but not an int: still a JSON number, not a string.
			jsonObject.addProperty(key, Long.parseLong(value));
		}
	}

	private static boolean isInteger(String value) {
		try {
			Integer.parseInt(value);
			return true;
		} catch (Exception e) {
			try {
				Long.parseLong(value);
				return true;
			} catch (Exception ignored) {
				return false;
			}
		}
	}
}
