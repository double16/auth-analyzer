package com.protect7.authanalyzer.controller;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import javax.swing.SwingUtilities;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.message.HttpHeader;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.gui.entity.SessionPanel;
import com.protect7.authanalyzer.gui.main.ConfigurationPanel;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.Setting;

/**
 * Creates and updates one Auth Analyzer session per PwnFox container. PwnFox
 * tags every request of a Firefox container with the X-PwnFox-Color header. The
 * configured headers (Authorization, Cookie or any custom one) of such a
 * request are taken over as "Header(s) to Replace" of the session named after
 * the color. Re-logging in a container therefore refreshes the corresponding
 * session automatically.
 * <p>
 * If the PwnFox Burp extension is loaded before the Auth Analyzer it strips the
 * color header and sets the Burp highlight instead, hence the highlight is used
 * as fallback.
 */
public class PwnFoxController {

	private static final String COLOR_HEADER_NAME = "X-PwnFox-Color";
	private static final List<String> PWNFOX_COLORS = Arrays.asList("red", "orange", "yellow", "green", "cyan", "blue",
			"pink", "magenta", "gray");
	private static final Pattern VALID_COLOR = Pattern.compile("[a-zA-Z0-9_-]{1,20}");
	// Holds the last taken over headers per color to not touch the GUI on every
	// single request
	private final ConcurrentHashMap<String, String> lastHeadersByColor = new ConcurrentHashMap<>();

	public void process(HttpRequestToBeSent request) {
		if (!Setting.getValueAsBoolean(Setting.Item.PWNFOX_AUTO_SESSION) || request == null) {
			return;
		}
		List<String> headers = new ArrayList<>();
		for (HttpHeader header : request.headers()) {
			headers.add(header.name() + ": " + header.value());
		}
		String color = getColor(request, headers);
		if (color == null) {
			return;
		}
		String headersToReplace = getHeadersToReplace(headers);
		if (headersToReplace.isEmpty() || headersToReplace.equals(lastHeadersByColor.put(color, headersToReplace))) {
			return;
		}
		SwingUtilities.invokeLater(() -> applyToSession(color, headersToReplace));
	}

	private String getColor(HttpRequestToBeSent request, List<String> headers) {
		String color = getHeaderValue(headers, COLOR_HEADER_NAME);
		if (color != null) {
			// The header is browser controlled, hence only accept values which are valid
			// session names
			return VALID_COLOR.matcher(color).matches() && !color.equals("Original") ? color : null;
		}
		if (request.annotations() != null && request.annotations().hasHighlightColor()) {
			String highlight = request.annotations().highlightColor().name().toLowerCase();
			if (PWNFOX_COLORS.contains(highlight)) {
				return highlight;
			}
		}
		return null;
	}

	private String getHeadersToReplace(List<String> headers) {
		StringBuilder headersToReplace = new StringBuilder();
		for (String headerName : Setting.getValueAsArray(Setting.Item.PWNFOX_HEADERS_TO_EXTRACT)) {
			if (!headerName.isEmpty()) {
				// Header can occur more than once (e.g. multiple Set-Cookie style custom
				// headers)
				for (String header : headers) {
					if (isHeader(header, headerName)) {
						if (!headersToReplace.isEmpty()) {
							headersToReplace.append("\n");
						}
						headersToReplace.append(header.trim());
					}
				}
			}
		}
		return headersToReplace.toString();
	}

	private String getHeaderValue(List<String> headers, String headerName) {
		for (String header : headers) {
			if (isHeader(header, headerName)) {
				return header.split(":", 2)[1].trim();
			}
		}
		return null;
	}

	private boolean isHeader(String header, String headerName) {
		String[] headerKeyValuePair = header.split(":", 2);
		return headerKeyValuePair.length == 2 && headerKeyValuePair[0].trim().equalsIgnoreCase(headerName);
	}

	private void applyToSession(String sessionName, String headersToReplace) {
		ConfigurationPanel configurationPanel = AuthAnalyzerExtension.mainPanel.getConfigurationPanel();
		SessionPanel sessionPanel = configurationPanel.getSessionPanelByName(sessionName);
		if (sessionPanel == null) {
			if (CurrentConfig.getCurrentConfig().isRunning()) {
				AuthAnalyzerExtension.api.logging().logToOutput("PwnFox: Can not create session '" + sessionName
						+ "' while the Auth Analyzer is running. Stop the Auth Analyzer to pick up the container.");
				return;
			}
			if (configurationPanel.createSession(sessionName, headersToReplace) == null) {
				lastHeadersByColor.remove(sessionName);
				return;
			}
			AuthAnalyzerExtension.api.logging().logToOutput("PwnFox: Created session '" + sessionName + "'");
		} else {
			sessionPanel.setHeadersToReplaceText(headersToReplace);
		}
		// Update the running session as well, otherwise the new headers apply only
		// after a restart
		Session session = CurrentConfig.getCurrentConfig().getSessionByName(sessionName);
		if (session != null) {
			session.setHeadersToReplace(headersToReplace);
			session.getStatusPanel().updateHeadersToReplace(session);
		}
	}
}
