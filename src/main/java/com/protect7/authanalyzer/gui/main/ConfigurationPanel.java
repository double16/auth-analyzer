package com.protect7.authanalyzer.gui.main;

import java.awt.Component;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.io.FileWriter;
import java.io.Serial;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.LinkedHashSet;
import java.util.Scanner;
import java.util.Set;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.AutoTabTitles;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.entities.AutoExtractLocation;
import com.protect7.authanalyzer.entities.FromToExtractLocation;
import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenBuilder;
import com.protect7.authanalyzer.entities.TokenLocation;
import com.protect7.authanalyzer.filter.FileTypeFilter;
import com.protect7.authanalyzer.filter.InScopeFilter;
import com.protect7.authanalyzer.filter.MethodFilter;
import com.protect7.authanalyzer.filter.OnlyProxyFilter;
import com.protect7.authanalyzer.filter.PathFilter;
import com.protect7.authanalyzer.filter.QueryFilter;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.filter.StatusCodeFilter;
import com.protect7.authanalyzer.gui.entity.SessionPanel;
import com.protect7.authanalyzer.gui.entity.TokenPanel;
import com.protect7.authanalyzer.gui.util.HintCheckBox;
import com.protect7.authanalyzer.gui.util.SessionTabbedPane;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.DataStorageProvider;
import com.protect7.authanalyzer.util.GenericHelper;
import com.protect7.authanalyzer.util.ThemeAware;
import burp.AuthAnalyzerExtension;

public class ConfigurationPanel extends JPanel implements ThemeAware {

	@Serial
	private static final long serialVersionUID = -4278008236240529083L;
	private final CurrentConfig config = CurrentConfig.getCurrentConfig();
	private String analyzerStoppedText() {
		return "\uD83D\uDD34 Analyzer Stopped";
	}

	private String analyzerStartedText() {
		return "\uD83D\uDFE2 Analyzer Running";
	}

	private String analyzerPausedText() {
		return "\uD83D\uDFE0 Analyzer Paused";
	}
	private final String DROP_REQUEST_TEXT = "Drop Original Requests";
	private final String STOP_DROP_REQUEST_TEXT = "Stop Drop Requests";
	private final JButton startStopButton = new JButton();
	private final JButton pauseButton = new JButton();
	// private final JLabel pendingRequestsLabel = new JLabel("Pending Requests
	// Queue: 0");
	private final JToggleButton dropOriginalButton = new JToggleButton(DROP_REQUEST_TEXT);
	private final JPanel filterPanel;
	private final LinkedHashMap<String, SessionPanel> sessionPanelMap = new LinkedHashMap<>();
	private final LinkedHashMap<String, SessionPanel> autoSessionPanelMap = new LinkedHashMap<>();
	private final Set<Session> previousAutoSessionObjects = new java.util.HashSet<>();
	private final Set<String> previousAutoTitles = new java.util.LinkedHashSet<>();
	private final SessionRegistry registry = SessionRegistry.getInstance();
	private final SessionRegistry.Listener registryListener = () -> {
		if (isDisposed()) {
			return;
		}
		if (javax.swing.SwingUtilities.isEventDispatchThread()) {
			refreshAutoTabs();
		} else {
			javax.swing.SwingUtilities.invokeLater(() -> {
				if (!isDisposed()) {
					refreshAutoTabs();
				}
			});
		}
	};
	private boolean disposed = false;

	private boolean isDisposed() {
		return disposed;
	}
	private final String PAUSE_TEXT = "\u23f8";
	private final String PLAY_TEXT = "\u25b6";
	private final SessionTabbedPane sessionTabbedPane = new SessionTabbedPane();
	boolean sessionListChanged = true;
	private final MainPanel mainPanel;

	public ConfigurationPanel(MainPanel mainPanel) {
		this.mainPanel = mainPanel;
		sessionTabbedPane.addNewSessionListener(() -> {
			String sessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Enter Name of Session");
			if (sessionName != null && isSessionNameValid(sessionName)) {
				createSession(sessionName);
			}
		});

		sessionTabbedPane.addCloneSessionListener(() -> {
			String newSessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Enter Name of New Session");
			if (newSessionName == null || !isSessionNameValid(newSessionName)) {
				return;
			}
			int currentIndex = sessionTabbedPane.getSelectedIndex();
			String currentSessionName = sessionTabbedPane.getTitleAt(currentIndex);
			SessionPanel currentPanel = currentSessionName == null ? null : sessionPanelMap.get(currentSessionName);
			if (currentPanel == null) {
				// Auto-generated tabs cannot be cloned
				return;
			}
			doCloneSession(newSessionName, currentPanel);
		});

		sessionTabbedPane.addRenameSessionListener(currentName -> {
			if (autoSessionPanelMap.containsKey(currentName)) {
				// Auto-generated tabs cannot be renamed
				return;
			}
			String sessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Rename Current Session:", currentName);
			if (sessionName != null && isSessionNameValid(sessionName)) {
				if (doModify()) {
					sessionTabbedPane.setTitleAt(getTabbedPaneIndexForTitle(currentName), sessionName);
					sessionPanelMap.put(sessionName, sessionPanelMap.get(currentName));
					sessionPanelMap.remove(currentName);
					sessionPanelMap.get(sessionName).setSessionName(sessionName);
				}
			}
		});

		sessionTabbedPane.addDeleteSessionListener(title -> {
			if (doModify()) {
				sessionPanelMap.remove(title);
				sessionTabbedPane.remove(getTabbedPaneIndexForTitle(title));
				sessionTabbedPane.setSelectedIndex(0);
			}
		});

		registry.addListener(registryListener);

		filterPanel = new JPanel();
		filterPanel.setLayout(new BoxLayout(filterPanel, BoxLayout.Y_AXIS));

		HintCheckBox onlyInScopeButton = new HintCheckBox("Only In Scope");
		onlyInScopeButton.setSelected(true);
		addFilter(new InScopeFilter(filterPanel.getComponentCount(), "Only In Scope requests are analyzed"),
				onlyInScopeButton, "");
		filterPanel.add(onlyInScopeButton);

		HintCheckBox onlyProxyButton = new HintCheckBox("Only Proxy Traffic");
		onlyProxyButton.setSelected(true);
		addFilter(
				new OnlyProxyFilter(filterPanel.getComponentCount(),
						"Analyze only proxy traffic. Unselect to analyze repeater and proxy traffic"),
				onlyProxyButton, "");
		filterPanel.add(onlyProxyButton);

		HintCheckBox fileTypeFilterButton = new HintCheckBox("Exclude Filetypes");
		fileTypeFilterButton.setSelected(true);
		addFilter(new FileTypeFilter(filterPanel.getComponentCount(), "Excludes every specified filetype"),
				fileTypeFilterButton, "Enter filetypes to filter. Comma separated.\r\neg: jpg, png, js");
		filterPanel.add(fileTypeFilterButton);

		HintCheckBox methodFilterButton = new HintCheckBox("Exclude HTTP Methods");
		methodFilterButton.setSelected(true);
		addFilter(new MethodFilter(filterPanel.getComponentCount(), "Excludes every specified http method"),
				methodFilterButton, "Enter HTTP methods to filter. Comma separated.\r\neg: OPTIONS, TRACE");
		filterPanel.add(methodFilterButton);

		HintCheckBox statusCodeFilterButton = new HintCheckBox("Exclude Status Codes");
		statusCodeFilterButton.setSelected(true);
		addFilter(new StatusCodeFilter(filterPanel.getComponentCount(), "Excludes every specified status code"),
				statusCodeFilterButton, "Enter status codes to filter. Comma separated.\r\neg: 204, 304");
		filterPanel.add(statusCodeFilterButton);

		HintCheckBox pathFilterButton = new HintCheckBox("Exclude Paths");
		pathFilterButton.setSelected(false);
		addFilter(
				new PathFilter(filterPanel.getComponentCount(),
						"Excludes every path that contains one of the specified string literals"),
				pathFilterButton,
				"Enter String literals for paths to be excluded. Comma separated.\r\neg: log, libraries");
		filterPanel.add(pathFilterButton);

		HintCheckBox queryFilterButton = new HintCheckBox("Exclude Queries / Params");
		queryFilterButton.setSelected(false);
		addFilter(
				new QueryFilter(filterPanel.getComponentCount(),
						"Excludes every GET query that contains one of the specified string literals"),
				queryFilterButton,
				"Enter string literals for queries to be excluded. Comma separated.\r\neg: log, core");
		filterPanel.add(queryFilterButton);
		startStopButton.setText(analyzerStoppedText());
		startStopButton.addActionListener(e -> {
			try {
				startStopButtonPressed();
			} catch (Exception ex) {
				AuthAnalyzerExtension.api.logging().logToError(ex);
			}

		});

		pauseButton.setText(PAUSE_TEXT);
		pauseButton.setEnabled(false);
		pauseButton.addActionListener(e -> pauseButtonPressed());

		dropOriginalButton.addActionListener(e -> dropOriginalButtonPressed());
		dropOriginalButton.setEnabled(false);

		setLayout(new GridBagLayout());
		JPanel startStopButtonPanel = new JPanel();
		startStopButtonPanel.setLayout(new GridBagLayout());
		GridBagConstraints c1 = new GridBagConstraints();
		c1.fill = GridBagConstraints.BOTH;
		c1.gridx = 0;
		c1.insets = new Insets(10, 0, 0, 5);
		c1.gridy = 1;
		c1.gridwidth = 1;
		startStopButtonPanel.add(startStopButton, c1);
		c1.gridx = 1;
		startStopButtonPanel.add(pauseButton, c1);
		c1.gridy = 2;
		c1.gridx = 0;
		c1.gridwidth = 2;
		startStopButtonPanel.add(dropOriginalButton, c1);
		c1.gridy = 3;
		startStopButtonPanel.add(new JLabel(" "), c1);

		GridBagConstraints c = new GridBagConstraints();
		c.gridx = 0;
		c.gridy = 0;
		c.anchor = GridBagConstraints.PAGE_START;
		c.fill = GridBagConstraints.NONE;
		c.weightx = 0.0;
		c.insets = new Insets(10, 20, 20, 20);

		add(startStopButtonPanel, c);
		c.gridx = 1;
		c.insets = new Insets(5, 20, 20, 20);
		// The Sessions pane absorbs all spare width so the controls stay pinned
		// to the left edge and the Filters to the right edge instead of the
		// whole three-column grid being centred with empty gutters either side.
		c.fill = GridBagConstraints.BOTH;
		c.weightx = 1.0;
		sessionTabbedPane.setBorder(
				new CompoundBorder(BorderFactory.createTitledBorder("Sessions"), new EmptyBorder(3, 3, 3, 3)));
		add(sessionTabbedPane, c);
		c.insets = new Insets(5, 20, 20, 25);
		c.gridx = 2;
		c.fill = GridBagConstraints.NONE;
		c.weightx = 0.0;
		filterPanel.setBorder(
				new CompoundBorder(BorderFactory.createTitledBorder("Filters"), new EmptyBorder(3, 3, 3, 3)));
		add(filterPanel, c);

	}

	/**
	 * Releases the panel: unregisters from the registry so no stale callbacks fire.
	 */
	public void dispose() {
		disposed = true;
		registry.removeListener(registryListener);
	}

	public void loadAutoStoredData() {
		if (javax.swing.SwingUtilities.isEventDispatchThread()) {
			loadAutoStoredDataInternal();
		} else {
			try {
				javax.swing.SwingUtilities.invokeAndWait(this::loadAutoStoredDataInternal);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				AuthAnalyzerExtension.api.logging()
						.logToOutput("Can not restore saved Data. Error Message: interrupted");
			} catch (java.lang.reflect.InvocationTargetException e) {
				AuthAnalyzerExtension.api.logging()
						.logToOutput("Can not restore saved Data. Error Message: " + e.getCause().getMessage());
			}
		}
	}

	private void loadAutoStoredDataInternal() {
		try {
			String storedData = DataStorageProvider.loadSetup();
			if (storedData != null) {
				loadSetup(storedData);
			}
			// Feed the auto-tab registry from the persisted sessions (if any)
			registry.replaceAll(DataStorageProvider.loadAuthSessions());
			for (String disabledUsername : DataStorageProvider.loadDisabledUsernames()) {
				registry.setEnabled(disabledUsername, false);
			}
			String persistedBaseline = DataStorageProvider.loadBaselineUsername();
			if (persistedBaseline != null) {
				registry.setBaselineUsername(persistedBaseline);
			}
			refreshAutoTabs();
			applyAutoTabOverrides(DataStorageProvider.loadAutoTabOverrides());
			mainPanel.updateDividerLocation();
		} catch (Exception e) {
			AuthAnalyzerExtension.api.logging()
					.logToOutput("Can not restore saved Data. Error Message: " + e.getMessage());
		}
		if (sessionPanelMap.isEmpty() && registry.getSessions().isEmpty() && getAutoSessionPanelCount() == 2) {
			// Baseline auto tabs only — still offer one starter custom session
			createSession("user1");
		}
		sessionTabbedPane.setSelectedIndex(0);
	}

	private int getAutoSessionPanelCount() {
		return autoSessionPanelMap.size();
	}

	/**
	 * Syncs the auto-managed tabs (unauth, invalid and one per discovered session)
	 * with the registry. Existing panels are reused; only missing tabs are created.
	 * Auto tabs yield to custom tabs with the same title.
	 */
	private void refreshAutoTabs() {
		List<AuthMaterial> materials = registry.getSessions();
		LinkedHashSet<String> desired = new LinkedHashSet<>();
		desired.add(AutoTabTitles.UNAUTH);
		desired.add(AutoTabTitles.INVALID);
		for (AuthMaterial material : materials) {
			if (!sessionPanelMap.containsKey(material.getUsername())) {
				desired.add(material.getUsername());
			}
		}
		// Remove auto tabs that are no longer desired
		for (String title : new ArrayList<>(autoSessionPanelMap.keySet())) {
			if (!desired.contains(title)) {
				autoSessionPanelMap.remove(title);
				sessionTabbedPane.removeAutoTab(title);
			}
		}
		// Rebuild the auto tabs in the desired order when the set or order changed
		List<String> currentOrder = new ArrayList<>(autoSessionPanelMap.keySet());
		boolean orderChanged = currentOrder.size() != desired.size();
		if (!orderChanged) {
			var wantIt = desired.iterator();
			for (String title : currentOrder) {
				if (!title.equals(wantIt.next())) {
					orderChanged = true;
					break;
				}
			}
		}
		if (orderChanged) {
			sessionTabbedPane.removeAllAutoTabs();
			LinkedHashMap<String, SessionPanel> rebuilt = new LinkedHashMap<>();
			for (String title : desired) {
				SessionPanel panel = autoSessionPanelMap.get(title);
				if (panel == null) {
					panel = createAutoSessionPanel(title);
				}
				rebuilt.put(title, panel);
				sessionTabbedPane.addAutoTab(title, panel);
			}
			autoSessionPanelMap.clear();
			autoSessionPanelMap.putAll(rebuilt);
		}
		// Update panel content in place so existing panels (and their runtime state)
		// are preserved while the content always reflects the registry
		for (String title : desired) {
			SessionPanel panel = autoSessionPanelMap.get(title);
			if (panel != null) {
				updateAutoSessionPanel(panel, title, materials);
			}
		}
		syncAutoSessionObjects();
	}

	private SessionPanel createAutoSessionPanel(String title) {
		SessionPanel panel = new SessionPanel(title, mainPanel);
		panel.setAutoManagedMode(true);
		// unauth/invalid must be typeable before the first edit, otherwise the
		// first keystroke that should freeze the tab can never happen.
		panel.setManuallyEditable(isSpecialAutoTab(title));
		panel.setAddIfMissing(false);
		if (AutoTabTitles.UNAUTH.equals(title)) {
			panel.setHeadersToReplaceText("");
			panel.setRemoveHeaders(true);
			panel.setHeadersToRemoveText(unauthHeadersToRemove(List.of()));
		} else if (AutoTabTitles.INVALID.equals(title)) {
			panel.setRemoveHeaders(false);
			panel.setHeadersToRemoveText("");
			panel.setHeadersToReplaceText(invalidHeaders(List.of()));
		} else {
			panel.setRemoveHeaders(false);
			panel.setHeadersToRemoveText("");
			panel.setHeadersToReplaceText("");
		}
		// Register listeners only after the initial values are set so creation
		// itself does not count as a user modification.
		panel.setManualChangeListener(() -> onAutoTabManualEdit(title));
		panel.setRevertToAutoListener(() -> revertAutoTab(title));
		return panel;
	}

	private static boolean isSpecialAutoTab(String title) {
		return AutoTabTitles.UNAUTH.equals(title) || AutoTabTitles.INVALID.equals(title);
	}

	private void onAutoTabManualEdit(String title) {
		SessionPanel panel = autoSessionPanelMap.get(title);
		if (panel == null || panel.isManualOverride()) {
			return;
		}
		panel.setManualOverride(true);
		syncAutoSessionObjects();
	}

	void revertAutoTab(String title) {
		SessionPanel panel = autoSessionPanelMap.get(title);
		if (panel == null || !panel.isManualOverride()) {
			return;
		}
		panel.setSuppressManualNotifications(true);
		try {
			panel.setManualOverride(false);
			updateAutoSessionPanel(panel, title, registry.getSessions());
		} finally {
			panel.setSuppressManualNotifications(false);
		}
		syncAutoSessionObjects();
	}

	void applyAutoTabOverrides(List<JsonObject> overrides) {
		if (overrides == null) {
			return;
		}
		for (JsonObject override : overrides) {
			try {
				SessionSnapshot spec = parseSessionSnapshot(override, "autoTabOverrides entry");
				SessionPanel panel = autoSessionPanelMap.get(spec.name());
				if (panel == null) {
					continue;
				}
				panel.setSuppressManualNotifications(true);
				try {
					panel.removeAllTokenPanels();
					panel.setHeadersToReplaceText(spec.headersToReplace());
					panel.setFilterRequestsWithSameHeader(spec.filterRequestsWithSameHeader());
					if (spec.removeHeaders() != null) {
						panel.setRemoveHeaders(spec.removeHeaders());
					}
					if (spec.headersToRemove() != null) {
						panel.setHeadersToRemoveText(spec.headersToRemove());
					}
					if (spec.restrictToScope() != null) {
						panel.setRestrictToScope(spec.restrictToScope());
					}
					if (spec.scopeUrl() != null) {
						panel.setRestrictToScopeText(spec.scopeUrl());
					}
					if (spec.testCors() != null) {
						panel.setTestCors(spec.testCors());
					}
					panel.setAddIfMissing(Boolean.TRUE.equals(spec.addIfMissing()));
					if (spec.matchAndReplaceList() != null) {
						panel.setMatchAndReplaceList(spec.matchAndReplaceList());
					}
					for (TokenSnapshot tokenSpec : spec.tokens()) {
						addTokenPanel(panel, tokenSpec);
					}
					panel.setManualOverride(true);
				} finally {
					panel.setSuppressManualNotifications(false);
				}
			} catch (Exception e) {
				AuthAnalyzerExtension.api.logging()
						.logToError("Could not restore saved auto tab override: " + e.getMessage());
			}
		}
		syncAutoSessionObjects();
	}

	private void updateAutoSessionPanel(SessionPanel panel, String title, List<AuthMaterial> materials) {
		if (panel.isManualOverride()) {
			return;
		}
		panel.setSuppressManualNotifications(true);
		try {
			updateAutoSessionPanelContent(panel, title, materials);
		} finally {
			panel.setSuppressManualNotifications(false);
		}
	}

	private void updateAutoSessionPanelContent(SessionPanel panel, String title, List<AuthMaterial> materials) {
		panel.setAddIfMissing(false);
		if (AutoTabTitles.UNAUTH.equals(title)) {
			panel.setHeadersToReplaceText("");
			panel.setRemoveHeaders(true);
			panel.setHeadersToRemoveText(unauthHeadersToRemove(materials));
		} else if (AutoTabTitles.INVALID.equals(title)) {
			panel.setHeadersToReplaceText(invalidHeaders(materials));
			panel.setRemoveHeaders(false);
			panel.setHeadersToRemoveText("");
		} else {
			AuthMaterial material = null;
			for (AuthMaterial m : materials) {
				if (m.getUsername().equals(title)) {
					material = m;
					break;
				}
			}
			if (material == null) {
				return;
			}
			panel.setHeadersToReplaceText(userHeaders(material));
		}
	}

	private String unauthHeadersToRemove(List<AuthMaterial> materials) {
		return discoveredTokens(materials).stream()
				.map(token -> token.kind() == LocatedToken.Kind.COOKIE ? "Cookie: " + token.name() : token.name() + ":")
				.collect(Collectors.joining("\n"));
	}

	private String invalidHeaders(List<AuthMaterial> materials) {
		return discoveredTokens(materials).stream()
				.map(token -> token.kind() == LocatedToken.Kind.COOKIE
						? "Cookie: " + token.name() + "=X"
						: token.name() + ": " + (token.bearerExpected() ? "Bearer X" : "X"))
				.collect(Collectors.joining("\n"));
	}

	/**
	 * Every token location discovered in the registry's sessions (auth, refresh,
	 * CSRF header and CSRF cookie), in first-seen order and deduplicated
	 * case-insensitively by kind and name. The {@code unauth} and {@code invalid}
	 * tabs are built only from these — configured sources that no session has
	 * actually carried are not listed.
	 */
	private List<LocatedToken> discoveredTokens(List<AuthMaterial> materials) {
		Set<String> seen = new HashSet<>();
		List<LocatedToken> tokens = new ArrayList<>();
		for (AuthMaterial material : materials) {
			addDiscoveredToken(tokens, seen, material.getAuthLocatedToken());
			material.getRefreshLocatedToken().ifPresent(token -> addDiscoveredToken(tokens, seen, token));
			material.getCsrfHeaderToken().ifPresent(token -> addDiscoveredToken(tokens, seen, token));
			material.getCsrfCookieToken().ifPresent(token -> addDiscoveredToken(tokens, seen, token));
		}
		return tokens;
	}

	private static void addDiscoveredToken(List<LocatedToken> tokens, Set<String> seen, LocatedToken token) {
		if (token != null && seen.add(token.kind().name() + ":" + token.name().toLowerCase())) {
			tokens.add(token);
		}
	}

	private String userHeaders(AuthMaterial material) {
		List<String> lines = new ArrayList<>();
		lines.add(locatedLine(material.getAuthLocatedToken()));
		material.getRefreshLocatedToken().ifPresent(token -> lines.add(locatedLine(token)));
		material.getCsrfHeaderToken().ifPresent(token -> lines.add(locatedLine(token)));
		material.getCsrfCookieToken().ifPresent(token -> lines.add(locatedLine(token)));
		return String.join("\n", lines);
	}

	private static String locatedLine(LocatedToken token) {
		if (token.kind() == LocatedToken.Kind.COOKIE) {
			return "Cookie: " + token.name() + "=" + token.value();
		}
		return token.name() + ": " + (token.bearerExpected() ? "Bearer " : "") + token.value();
	}

	/**
	 * Reconciles the auto-managed sessions in the config with the present auto
	 * panels. Custom sessions are left untouched.
	 */
	private void syncAutoSessionObjects() {
		List<Session> ordered = new ArrayList<>();
		Set<Session> autoSessionObjects = new HashSet<>();
		Set<String> currentAutoTitles = new LinkedHashSet<>(autoSessionPanelMap.keySet());
		boolean structureChanged = !currentAutoTitles.equals(previousAutoTitles);
		for (String title : autoSessionPanelMap.keySet()) {
			SessionPanel panel = autoSessionPanelMap.get(title);
			if (panel == null) {
				continue;
			}
			// Reuse the previous auto-created session object (preserving its runtime
			// state); a session with the same name that was not auto-created is a
			// custom session which wins - in that case a fresh auto session object is
			// created anyway (it simply shadows nothing since the auto tab yields to
			// the custom tab in the pane).
			Session existing = config.getSessionByName(title);
			if (existing != null && !previousAutoSessionObjects.contains(existing)) {
				existing = null;
			}
			if (existing == null) {
				existing = new Session(title, panel.getHeadersToReplaceText(), panel.isRemoveHeaders(),
						panel.getHeadersToRemoveText(), panel.isFilterRequestsWithSameHeader(),
						panel.isRestrictToScope(), panel.getScopeUrl(), panel.isTestCors(),
						panel.isManualOverride() ? tokensFromPanel(panel) : new ArrayList<>(),
						panel.getMatchAndReplaceList(), panel.getStatusPanel());
				existing.setAddIfMissing(panel.isAddIfMissing());
				structureChanged = true;
			} else {
				existing.setHeadersToReplace(panel.getHeadersToReplaceText());
				existing.setRemoveHeaders(panel.isRemoveHeaders());
				existing.setHeadersToRemove(panel.getHeadersToRemoveText());
				existing.setFilterRequestsWithSameHeader(panel.isFilterRequestsWithSameHeader());
				existing.setRestrictToScope(panel.isRestrictToScope());
				existing.setScopeUrl(panel.getScopeUrl());
				existing.setTestCors(panel.isTestCors());
				existing.setAddIfMissing(panel.isAddIfMissing());
				existing.setMatchAndReplaceList(panel.getMatchAndReplaceList());
				if (panel.isManualOverride()) {
					syncManualTokens(existing, panel);
				} else {
					existing.setTokens(new ArrayList<>());
				}
			}
			existing.setManualOverride(panel.isManualOverride());
			// Keep the status panel summary in sync with the refreshed headers
			// (same as the PwnFox auto-session path does)
			existing.getStatusPanel().updateHeadersToReplace(existing);
			existing.setDisabled(registry.isDisabled(title));
			autoSessionObjects.add(existing);
			ordered.add(existing);
		}
		// Keep the existing custom session objects in their current order; sessions
		// that were auto-managed and are no longer desired are dropped entirely
		for (Session session : config.getSessions()) {
			if (!currentAutoTitles.contains(session.getName()) && !autoSessionObjects.contains(session)
					&& !previousAutoSessionObjects.contains(session)) {
				ordered.add(session);
			}
		}
		config.getSessions().clear();
		for (Session session : ordered) {
			config.getSessions().add(session);
		}
		previousAutoSessionObjects.clear();
		previousAutoSessionObjects.addAll(autoSessionObjects);
		previousAutoTitles.clear();
		previousAutoTitles.addAll(currentAutoTitles);
		if (structureChanged) {
			fireTableStructureChange();
		}
	}

	private ArrayList<Token> tokensFromPanel(SessionPanel panel) {
		ArrayList<Token> tokenList = new ArrayList<>();
		for (TokenPanel tokenPanel : panel.getTokenPanelList()) {
			Token token = new TokenBuilder().setName(tokenPanel.getTokenName())
					.setTokenLocationSet(tokenPanel.getTokenLocationSet())
					.setAutoExtractLocationSet(tokenPanel.getAutoExtractLocationSet())
					.setFromToExtractLocationSet(tokenPanel.getFromToExtractLocationSet())
					.setValue(tokenPanel.getStaticTokenValue()).setExtractName(tokenPanel.getAutoExtractFieldName())
					.setGrepFromString(tokenPanel.getGrepFromString()).setGrepToString(tokenPanel.getGrepToString())
					.setIsRemove(tokenPanel.isRemoveToken()).setIsAutoExtract(tokenPanel.isAutoExtract())
					.setIsStaticValue(tokenPanel.isStaticValue()).setIsFromToString(tokenPanel.isFromToString())
					.setIsPromptForInput(tokenPanel.isPromptForInput())
					.setIsCaseSensitiveTokenName(tokenPanel.isCaseSensitiveTokenName())
					.setIsAddIfNotExists(tokenPanel.isAddTokenIfNotExists()).setIsUrlEncoded(tokenPanel.isUrlEncoded())
					.setIsUrlDecoded(tokenPanel.isUrlDecoded()).setAliases(tokenPanel.getAliases()).build();
			tokenList.add(token);
		}
		return tokenList;
	}

	/**
	 * Rebuilds the session's tokens from a manual auto panel only when the set of
	 * token names changed, preserving runtime values of existing tokens otherwise.
	 */
	private void syncManualTokens(Session existing, SessionPanel panel) {
		List<String> panelNames = panel.getTokenPanelList().stream().map(TokenPanel::getTokenName).toList();
		List<String> existingNames = existing.getTokens().stream().map(Token::getName).toList();
		if (panelNames.equals(existingNames)) {
			return;
		}
		ArrayList<Token> rebuilt = tokensFromPanel(panel);
		for (Token newToken : rebuilt) {
			for (Token oldToken : existing.getTokens()) {
				if (newToken.getName().equals(oldToken.getName())) {
					if (newToken.isAutoExtract() && oldToken.isAutoExtract()
							|| newToken.isFromToString() && oldToken.isFromToString()) {
						newToken.setValue(oldToken.getRawValue());
						newToken.setRequestResponse(oldToken.getRequestResponse());
					}
				}
			}
		}
		existing.setTokens(rebuilt);
	}

	void fireTableStructureChange() {
		if (config.getTableModel() != null) {
			config.getTableModel().fireTableStructureChanged();
		}
	}

	public void saveSetup() {
		JFileChooser chooser = new JFileChooser();
		chooser.setSelectedFile(new File("Auth_Analyzer_Setup.json"));
		int status = chooser.showSaveDialog(this);
		if (status == JFileChooser.APPROVE_OPTION) {
			File file = chooser.getSelectedFile();
			if (!file.getName().endsWith(".json")) {
				String newFileName;
				if (file.getName().lastIndexOf(".") != -1) {
					int index = file.getAbsolutePath().lastIndexOf(".");
					newFileName = file.getAbsolutePath().substring(0, index);
				} else {
					newFileName = file.getAbsolutePath();
				}
				newFileName = newFileName + ".json";
				file = new File(newFileName);
			}
			try {
				FileWriter writer = new FileWriter(file);
				createSessionObjects(false);
				writer.write(DataStorageProvider.getSetupAsJsonString());
				writer.close();
				JOptionPane.showMessageDialog(this, "Successfully saved to\n" + file.getAbsolutePath());
			} catch (Exception e) {
				AuthAnalyzerExtension.api.logging()
						.logToError("Error. Can not write setup to JSON file. " + e.getMessage());
				JOptionPane.showMessageDialog(this, "Error.\nCan not write setup to JSON file.");
			}
		}
	}

	public void loadSetup() {
		if (doModify()) {
			JFileChooser chooser = new JFileChooser();
			int status = chooser.showOpenDialog(this);
			if (status == JFileChooser.APPROVE_OPTION) {
				File selectedFile = chooser.getSelectedFile();
				if (selectedFile != null) {
					Scanner scanner;
					StringBuilder jsonString = new StringBuilder();
					try {
						scanner = new Scanner(selectedFile);
						while (scanner.hasNextLine()) {
							jsonString.append(scanner.nextLine());
						}
						scanner.close();
						loadSetup(jsonString.toString());
						mainPanel.updateDividerLocation();
						JOptionPane.showMessageDialog(this, "Setup successfully loaded");
					} catch (Exception e) {
						AuthAnalyzerExtension.api.logging()
								.logToError("Error. Can not load setup from JSON file. " + e.getMessage());
						JOptionPane.showMessageDialog(this, "Error.\nCan not load setup from JSON file.");
					}
				}
			}
		}
	}

	private void dropOriginalButtonPressed() {
		setDropOriginalRequest(!CurrentConfig.getCurrentConfig().isDropOriginal());
	}

	private void setDropOriginalRequest(boolean dropRequests) {
		if (dropRequests) {
			dropOriginalButton.setText(STOP_DROP_REQUEST_TEXT);
			dropOriginalButton.setSelected(true);
			CurrentConfig.getCurrentConfig().setDropOriginal(true);
		} else {
			dropOriginalButton.setText(DROP_REQUEST_TEXT);
			dropOriginalButton.setSelected(false);
			CurrentConfig.getCurrentConfig().setDropOriginal(false);
		}
	}

	private boolean isSessionNameValid(String sessionName) {
		if (sessionName != null && !sessionName.isEmpty() && !sessionPanelMap.containsKey(sessionName)
				&& !isReservedAutoTabTitle(sessionName) && !sessionName.equals("Original")) {
			return true;
		} else {
			JOptionPane.showMessageDialog(this, "The entered Session Name is invalid", "Session Name Invalid",
					JOptionPane.WARNING_MESSAGE);
			return false;
		}
	}

	private boolean isReservedAutoTabTitle(String sessionName) {
		return AutoTabTitles.UNAUTH.equals(sessionName) || AutoTabTitles.INVALID.equals(sessionName)
				|| autoSessionPanelMap.containsKey(sessionName);
	}

	private SessionPanel createSession(String sessionName) {
		if (doModify()) {
			SessionPanel sessionPanel = new SessionPanel(sessionName, mainPanel);
			sessionTabbedPane.add(sessionName, sessionPanel);
			sessionTabbedPane.setSelectedIndex(sessionTabbedPane.getTabCount() - 2);
			sessionPanelMap.put(sessionName, sessionPanel);
			return sessionPanel;
		} else {
			return null;
		}
	}

	private boolean doCloneSession(String newSessionName, SessionPanel sessionPanelToClone) {
		if (doModify()) {
			SessionPanel sessionPanel = new SessionPanel(newSessionName, mainPanel);
			sessionPanel.setHeadersToReplaceText(sessionPanelToClone.getHeadersToReplaceText());
			sessionPanel.setHeadersToRemoveText(sessionPanelToClone.getHeadersToRemoveText());
			sessionPanel.setRemoveHeaders(sessionPanelToClone.isRemoveHeaders());
			sessionPanel.setFilterRequestsWithSameHeader(sessionPanelToClone.isFilterRequestsWithSameHeader());
			sessionPanel.setRestrictToScope(sessionPanelToClone.isRestrictToScope());
			sessionPanel.setRestrictToScopeText(sessionPanelToClone.getRestrictToScopeText());
			sessionPanel.setTestCors(sessionPanelToClone.isTestCors());
			sessionPanel.setAddIfMissing(sessionPanelToClone.isAddIfMissing());
			sessionPanel.setMatchAndReplaceList(sessionPanelToClone.getMatchAndReplaceList());
			for (TokenPanel tokenPanel : sessionPanelToClone.getTokenPanelList()) {
				TokenPanel newTokenPanel = sessionPanel.addToken(tokenPanel.getTokenName());
				newTokenPanel.setTokenLocationSet(tokenPanel.getTokenLocationSet());
				newTokenPanel.setAutoExtractLocationSet(tokenPanel.getAutoExtractLocationSet());
				newTokenPanel.setFromToExtractLocationSet(tokenPanel.getFromToExtractLocationSet());
				newTokenPanel.setIsRemoveToken(tokenPanel.isRemoveToken());
				newTokenPanel.setAddTokenIfNotExists(tokenPanel.isAddTokenIfNotExists());
				newTokenPanel.setCaseSensitiveTokenName(tokenPanel.isCaseSensitiveTokenName());
				newTokenPanel.setUrlEncoded(tokenPanel.isUrlEncoded());
				newTokenPanel.setUrlDecoded(tokenPanel.isUrlDecoded());
				newTokenPanel.setAliases(tokenPanel.getAliases());
				if (tokenPanel.isAutoExtract()) {
					newTokenPanel.setAutoExtractFieldName(tokenPanel.getAutoExtractFieldName());
				}
				if (tokenPanel.isStaticValue()) {
					newTokenPanel.setStaticTokenValue(tokenPanel.getStaticTokenValue());
				}
				if (tokenPanel.isFromToString()) {
					newTokenPanel.setFromToString(tokenPanel.getGrepFromString(), tokenPanel.getGrepToString());
				}
				if (tokenPanel.isPromptForInput()) {
					newTokenPanel.setPromptForInput();
				}
			}
			sessionTabbedPane.add(newSessionName, sessionPanel);
			sessionTabbedPane.setSelectedIndex(sessionTabbedPane.getTabCount() - 2);
			sessionPanelMap.put(newSessionName, sessionPanel);
			return true;
		} else {
			return false;
		}
	}

	// Creates a new session if session name not already exists and set header to
	// replace text
	public SessionPanel createSession(String sessionName, String headerToReplace) {
		if (!sessionPanelMap.containsKey(sessionName)) {
			SessionPanel sessionPanel = createSession(sessionName);
			if (sessionPanel != null) {
				sessionPanel.setHeadersToReplaceText(headerToReplace);
				return sessionPanel;
			}
		}
		return null;
	}

	private boolean doModify() {
		if (config.getTableModel() != null && config.getTableModel().getRowCount() > 0 && !sessionListChanged) {
			int selection = JOptionPane.showConfirmDialog(this,
					"You are going to modify your session setup." + "\nTable data will be lost.",
					"Change Session Setup", JOptionPane.OK_CANCEL_OPTION);
			if (selection == JOptionPane.YES_OPTION) {
				sessionListChanged = true;
				mainPanel.getCenterPanel().clearTable();
				return true;
			} else {
				return false;
			}
		} else {
			sessionListChanged = true;
			return true;
		}
	}

	public SessionPanel getSessionPanelByName(String name) {
		// Custom tabs only - auto tabs are derived from the registry and must not be
		// modified by external callers (e.g. PwnFox)
		return sessionPanelMap.get(name);
	}

	/** Panel of an auto tab by title, or null if the tab does not exist. */
	public SessionPanel getAutoSessionPanelByName(String name) {
		return autoSessionPanelMap.get(name);
	}

	/** All session panels (auto tabs first, custom tabs second). */
	private java.util.List<SessionPanel> allPanels() {
		java.util.List<SessionPanel> panels = new java.util.ArrayList<>(autoSessionPanelMap.values());
		panels.addAll(sessionPanelMap.values());
		return panels;
	}

	/**
	 * Names of the auto-managed tabs (unauth/invalid and one per discovered
	 * session).
	 */
	public ArrayList<String> getAutoSessionNames() {
		return new ArrayList<>(autoSessionPanelMap.keySet());
	}

	public void setSelectedSession(String sessionName) {
		int index = getTabbedPaneIndexForTitle(sessionName);
		if (index != -1) {
			sessionTabbedPane.setSelectedIndex(index);
		}
	}

	private int getTabbedPaneIndexForTitle(String title) {
		for (int i = 0; i < sessionTabbedPane.getTabCount() - 1; i++) {
			if (sessionTabbedPane.getTitleAt(i).equals(title)) {
				return i;
			}
		}
		return -1;
	}

	public ArrayList<String> getSessionNames() {
		return new ArrayList<>(sessionPanelMap.keySet());
	}

	private void addFilter(RequestFilter filter, HintCheckBox onOffButton, String inputDialogText) {
		config.addRequestFilter(filter);
		filter.registerOnOffButton(onOffButton);
		onOffButton.addActionListener(e -> {
			if (onOffButton.isSelected() && filter.hasStringLiterals()) {
				String[] inputArray = getInputArray(onOffButton, inputDialogText,
						GenericHelper.getArrayAsString(filter.getFilterStringLiterals()));
				if (inputArray != null) {
					filter.setFilterStringLiterals(inputArray);
				}
			}
		});
	}

	public void startStopButtonPressed() {
		if (sessionPanelMap.isEmpty() && autoSessionPanelMap.isEmpty()) {
			JOptionPane.showMessageDialog(this, "No Session Created");
		} else {
			if (config.isRunning() || pauseButton.getText().equals(PLAY_TEXT)) {
				for (SessionPanel panel : allPanels()) {
					panel.setStopped();
				}
				sessionTabbedPane.setModifEnabled(true);
				pauseButton.setText(PAUSE_TEXT);
				pauseButton.setEnabled(false);
				dropOriginalButton.setEnabled(false);
				setDropOriginalRequest(false);
				config.setRunning(false);
				startStopButton.setText(analyzerStoppedText());
			} else {
				// Validate all defined Tokens first
				boolean success = true;
				for (String session : sessionPanelMap.keySet()) {
					SessionPanel sessionPanel = sessionPanelMap.get(session);
					if (!sessionPanel.tokensValid() || !sessionPanel.isHeaderValid() || !sessionPanel.isScopeValid()) {
						success = false;
						setSelectedSession(session);
						break;
					}
				}
				if (success) {
					createSessionObjects(true);
					// Auto Store
					try {
						DataStorageProvider.saveSetup();
					} catch (Exception e) {
						AuthAnalyzerExtension.api.logging()
								.logToOutput("Can not store setup. Error Message: " + e.getMessage());
					}

					for (RequestFilter filter : config.getRequestFilterList()) {
						filter.resetFilteredAmount();
					}

					if (sessionListChanged || mainPanel.getCenterPanel().comparePanesOutOfSync()) {
						mainPanel.getCenterPanel().initCenterPanel();
					}
					sessionTabbedPane.setModifEnabled(false);
					pauseButton.setEnabled(true);
					dropOriginalButton.setEnabled(true);
					config.setRunning(true);
					startStopButton.setText(analyzerStartedText());
					sessionListChanged = false;
				}
			}
			mainPanel.updateDividerLocation();
		}
	}

	public void createSessionObjects(boolean setRunning) {
		List<String> allNames = new ArrayList<>(autoSessionPanelMap.keySet());
		allNames.addAll(sessionPanelMap.keySet());
		if (allNames.size() != config.getSessions().size()) {
			sessionListChanged = true;
		}
		for (String session : allNames) {
			if (config.getSessionByName(session) == null) {
				sessionListChanged = true;
				break;
			}
		}
		if (sessionListChanged) {
			config.clearSessionList();
			// The rebuilt auto sessions below replace the previously tracked ones;
			// re-track them so syncAutoSessionObjects() reuses them instead of
			// creating duplicates and re-adding these as custom sessions.
			previousAutoSessionObjects.clear();
			previousAutoTitles.clear();
		}
		for (String sessionName : allNames) {
			SessionPanel sessionPanel = getPanelForName(sessionName);
			if (sessionPanel == null) {
				continue;
			}
			ArrayList<Token> tokenList = tokensFromPanel(sessionPanel);
			Session newSession;
			if (sessionListChanged) {
				newSession = new Session(sessionName, sessionPanel.getHeadersToReplaceText(),
						sessionPanel.isRemoveHeaders(), sessionPanel.getHeadersToRemoveText(),
						sessionPanel.isFilterRequestsWithSameHeader(), sessionPanel.isRestrictToScope(),
						sessionPanel.getScopeUrl(), sessionPanel.isTestCors(), tokenList,
						sessionPanel.getMatchAndReplaceList(), sessionPanel.getStatusPanel());
				newSession.setAddIfMissing(sessionPanel.isAddIfMissing());
				config.addSession(newSession);
				if (autoSessionPanelMap.containsKey(sessionName)) {
					previousAutoSessionObjects.add(newSession);
					previousAutoTitles.add(sessionName);
				}
			} else {
				newSession = config.getSessionByName(sessionName);
				newSession.setHeadersToReplace(sessionPanel.getHeadersToReplaceText());
				newSession.setRemoveHeaders(sessionPanel.isRemoveHeaders());
				newSession.setHeadersToRemove(sessionPanel.getHeadersToRemoveText());
				newSession.setFilterRequestsWithSameHeader(sessionPanel.isFilterRequestsWithSameHeader());
				newSession.setRestrictToScope(sessionPanel.isRestrictToScope());
				newSession.setScopeUrl(sessionPanel.getScopeUrl());
				newSession.setTestCors(sessionPanel.isTestCors());
				newSession.setAddIfMissing(sessionPanel.isAddIfMissing());
				newSession.setMatchAndReplaceList(sessionPanel.getMatchAndReplaceList());
				for (Token newToken : tokenList) {
					for (Token oldToken : newSession.getTokens()) {
						if (newToken.getName().equals(oldToken.getName())) {
							if (newToken.isAutoExtract() && oldToken.isAutoExtract()
									|| newToken.isFromToString() && oldToken.isFromToString()) {
								newToken.setValue(oldToken.getRawValue());
								newToken.setRequestResponse(oldToken.getRequestResponse());
							}
						}
					}
				}
				newSession.setTokens(tokenList);
			}
			if (setRunning) {
				sessionPanel.setRunning();
				sessionPanel.getStatusPanel().init(newSession);
			}
			newSession.setManualOverride(sessionPanel.isManualOverride());
		}
	}

	/**
	 * Returns the SessionPanel for the given name (auto tabs first, custom panels
	 * second).
	 */
	private SessionPanel getPanelForName(String name) {
		SessionPanel autoPanel = autoSessionPanelMap.get(name);
		if (autoPanel != null) {
			return autoPanel;
		}
		return sessionPanelMap.get(name);
	}

	private record TokenSnapshot(String name, EnumSet<TokenLocation> tokenLocationSet,
			EnumSet<AutoExtractLocation> autoExtractLocationSet,
			EnumSet<FromToExtractLocation> fromToExtractLocationSet, Boolean addIfNotExists, Boolean urlEncoded,
			Boolean urlDecoded, String aliases, Boolean caseSensitiveTokenName, boolean remove, boolean autoExtract,
			boolean staticValue, boolean fromToString, boolean promptForInput, String extractName,
			String grepFromString, String grepToString, String value) {
	}

	private record SessionSnapshot(String name, String headersToReplace, boolean filterRequestsWithSameHeader,
			Boolean removeHeaders, String headersToRemove, Boolean restrictToScope, String scopeUrl, Boolean testCors,
			Boolean addIfMissing, List<MatchAndReplace> matchAndReplaceList, List<TokenSnapshot> tokens) {
	}

	private record FilterSnapshot(int filterIndex, boolean isSelected, String[] stringLiterals) {
	}

	private record SetupSnapshot(List<SessionSnapshot> sessions, List<FilterSnapshot> filters) {
	}

	void loadSetup(String jsonString) {
		SetupSnapshot snapshot = parseSetupSnapshot(jsonString);
		sessionPanelMap.clear();
		sessionTabbedPane.removeAll();
		for (SessionSnapshot sessionSpec : snapshot.sessions()) {
			addSessionPanel(sessionSpec);
		}
		sessionTabbedPane.setModifEnabled(true);
		for (FilterSnapshot filterSpec : snapshot.filters()) {
			applyFilterSnapshot(filterSpec);
		}
	}

	private void addSessionPanel(SessionSnapshot sessionSpec) {
		SessionPanel sessionPanel = new SessionPanel(sessionSpec.name(), mainPanel);
		sessionPanel.setHeadersToReplaceText(sessionSpec.headersToReplace());
		sessionPanel.setFilterRequestsWithSameHeader(sessionSpec.filterRequestsWithSameHeader());
		if (sessionSpec.removeHeaders() != null) {
			sessionPanel.setRemoveHeaders(sessionSpec.removeHeaders());
		}
		if (sessionSpec.headersToRemove() != null) {
			sessionPanel.setHeadersToRemoveText(sessionSpec.headersToRemove());
		}
		if (sessionSpec.restrictToScope() != null) {
			sessionPanel.setRestrictToScope(sessionSpec.restrictToScope());
		}
		if (sessionSpec.scopeUrl() != null) {
			sessionPanel.setRestrictToScopeText(sessionSpec.scopeUrl());
		}
		if (sessionSpec.testCors() != null) {
			sessionPanel.setTestCors(sessionSpec.testCors());
		}
		if (sessionSpec.addIfMissing() != null) {
			sessionPanel.setAddIfMissing(sessionSpec.addIfMissing());
		}
		if (sessionSpec.matchAndReplaceList() != null) {
			sessionPanel.setMatchAndReplaceList(sessionSpec.matchAndReplaceList());
		}
		for (TokenSnapshot tokenSpec : sessionSpec.tokens()) {
			addTokenPanel(sessionPanel, tokenSpec);
		}
		sessionTabbedPane.add(sessionPanel.getSessionName(), sessionPanel);
		sessionPanelMap.put(sessionPanel.getSessionName(), sessionPanel);
	}

	private void addTokenPanel(SessionPanel sessionPanel, TokenSnapshot tokenSpec) {
		TokenPanel tokenPanel = sessionPanel.addToken(tokenSpec.name());
		if (tokenSpec.tokenLocationSet() != null) {
			tokenPanel.setTokenLocationSet(tokenSpec.tokenLocationSet());
		}
		if (tokenSpec.autoExtractLocationSet() != null) {
			tokenPanel.setAutoExtractLocationSet(tokenSpec.autoExtractLocationSet());
		}
		if (tokenSpec.fromToExtractLocationSet() != null) {
			tokenPanel.setFromToExtractLocationSet(tokenSpec.fromToExtractLocationSet());
		}
		if (tokenSpec.addIfNotExists() != null) {
			tokenPanel.setAddTokenIfNotExists(tokenSpec.addIfNotExists());
		}
		if (tokenSpec.urlEncoded() != null) {
			tokenPanel.setUrlEncoded(tokenSpec.urlEncoded());
		}
		if (tokenSpec.urlDecoded() != null) {
			tokenPanel.setUrlDecoded(tokenSpec.urlDecoded());
		}
		if (tokenSpec.aliases() != null) {
			tokenPanel.setAliases(tokenSpec.aliases());
		}
		if (tokenSpec.caseSensitiveTokenName() != null) {
			tokenPanel.setCaseSensitiveTokenName(tokenSpec.caseSensitiveTokenName());
		}
		tokenPanel.setIsRemoveToken(tokenSpec.remove());
		tokenPanel.setTokenValueComboBox(tokenSpec.autoExtract(), tokenSpec.staticValue(), tokenSpec.fromToString(),
				tokenSpec.promptForInput());
		if (tokenSpec.extractName() != null) {
			tokenPanel.setGenericTextFieldText(tokenSpec.extractName());
		} else if (tokenSpec.grepFromString() != null && tokenSpec.grepToString() != null) {
			tokenPanel.setGenericTextFieldText(
					"from [" + tokenSpec.grepFromString() + "] to [" + tokenSpec.grepToString() + "]");
		} else if (tokenSpec.value() != null) {
			tokenPanel.setGenericTextFieldText(tokenSpec.value());
		}
	}

	private void applyFilterSnapshot(FilterSnapshot filterSpec) {
		RequestFilter requestFilter = config.getRequestFilterAt(filterSpec.filterIndex());
		requestFilter.setIsSelected(filterSpec.isSelected());
		if (filterSpec.stringLiterals() != null) {
			requestFilter.setFilterStringLiterals(filterSpec.stringLiterals());
		}
	}

	private SetupSnapshot parseSetupSnapshot(String jsonString) {
		if (jsonString == null || jsonString.trim().isEmpty()) {
			throw new IllegalArgumentException("Invalid setup file: file is empty");
		}
		JsonObject root;
		try {
			JsonElement parsed = JsonParser.parseString(jsonString);
			if (parsed == null || !parsed.isJsonObject()) {
				throw new IllegalArgumentException("Invalid setup file: expected a JSON object at the root");
			}
			root = parsed.getAsJsonObject();
		} catch (JsonSyntaxException | IllegalStateException e) {
			throw new IllegalArgumentException("Invalid setup file: not valid JSON", e);
		}
		JsonArray storedSessions = requireArray(root.get("sessions"), "sessions");
		List<SessionSnapshot> sessions = new ArrayList<>();
		for (int i = 0; i < storedSessions.size(); i++) {
			String context = "sessions[" + i + "]";
			sessions.add(parseSessionSnapshot(requireJsonObject(storedSessions.get(i), context), context));
		}
		JsonArray storedFilters = requireArray(root.get("filters"), "filters");
		List<FilterSnapshot> filters = new ArrayList<>();
		for (int i = 0; i < storedFilters.size(); i++) {
			String context = "filters[" + i + "]";
			filters.add(parseFilterSnapshot(requireJsonObject(storedFilters.get(i), context), context));
		}
		return new SetupSnapshot(sessions, filters);
	}

	private SessionSnapshot parseSessionSnapshot(JsonObject sessionObject, String context) {
		String sessionName = requireString(sessionObject, "name", context);
		String headersToReplace = requireString(sessionObject, "headersToReplace", context);
		boolean filterRequestsWithSameHeader = requireBoolean(sessionObject, "filterRequestsWithSameHeader", context);
		Boolean removeHeaders = optionalBoolean(sessionObject, "removeHeaders", context);
		String headersToRemove = optionalString(sessionObject, "headersToRemove", context);
		Boolean restrictToScope = optionalBoolean(sessionObject, "restrictToScope", context);
		String scopeUrl = optionalString(sessionObject, "scopeUrl", context);
		Boolean testCors = optionalBoolean(sessionObject, "testCors", context);
		Boolean addIfMissing = optionalBoolean(sessionObject, "addIfMissing", context);
		List<MatchAndReplace> matchAndReplaceList = parseMatchAndReplaceList(sessionObject.get("matchAndReplaceList"),
				context);
		JsonElement tokensElement = sessionObject.get("tokens");
		if (tokensElement == null || !tokensElement.isJsonArray()) {
			throw new IllegalArgumentException("Invalid setup file: " + context + " missing or invalid 'tokens' array");
		}
		JsonArray tokensArray = tokensElement.getAsJsonArray();
		List<TokenSnapshot> tokens = new ArrayList<>();
		for (int i = 0; i < tokensArray.size(); i++) {
			String tokenContext = context + " tokens[" + i + "]";
			tokens.add(parseTokenSnapshot(requireJsonObject(tokensArray.get(i), tokenContext), tokenContext));
		}
		return new SessionSnapshot(sessionName, headersToReplace, filterRequestsWithSameHeader, removeHeaders,
				headersToRemove, restrictToScope, scopeUrl, testCors, addIfMissing, matchAndReplaceList, tokens);
	}

	private List<MatchAndReplace> parseMatchAndReplaceList(JsonElement element, String context) {
		if (element == null || element.isJsonNull()) {
			return null;
		}
		if (!element.isJsonArray()) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " has invalid 'matchAndReplaceList' array");
		}
		List<MatchAndReplace> matchAndReplaceList = new ArrayList<>();
		for (JsonElement entryElement : element.getAsJsonArray()) {
			JsonObject entryObject = requireJsonObject(entryElement, context + " matchAndReplaceList entry");
			JsonElement matchElement = entryObject.get("match");
			JsonElement replaceElement = entryObject.get("replace");
			if (matchElement == null || replaceElement == null) {
				continue;
			}
			if (!matchElement.isJsonPrimitive() || !replaceElement.isJsonPrimitive()) {
				throw new IllegalArgumentException("Invalid setup file: " + context
						+ " has invalid string 'match'/'replace' in matchAndReplaceList entry");
			}
			Boolean regex = optionalBoolean(entryObject, "regex", context);
			matchAndReplaceList.add(new MatchAndReplace(matchElement.getAsString(), replaceElement.getAsString(),
					regex != null && regex));
		}
		return matchAndReplaceList;
	}

	private TokenSnapshot parseTokenSnapshot(JsonObject tokenObject, String context) {
		String name = requireString(tokenObject, "name", context);
		EnumSet<TokenLocation> tokenLocationSet = optionalEnumSet(tokenObject, "tokenLocationSet", context,
				TokenLocation.class);
		EnumSet<AutoExtractLocation> autoExtractLocationSet = optionalEnumSet(tokenObject, "autoExtractLocationSet",
				context, AutoExtractLocation.class);
		EnumSet<FromToExtractLocation> fromToExtractLocationSet = optionalEnumSet(tokenObject,
				"fromToExtractLocationSet", context, FromToExtractLocation.class);
		Boolean addIfNotExists = optionalBoolean(tokenObject, "addIfNotExists", context);
		Boolean urlEncoded = optionalBoolean(tokenObject, "urlEncoded", context);
		Boolean urlDecoded = optionalBoolean(tokenObject, "urlDecoded", context);
		String aliases = optionalString(tokenObject, "aliases", context);
		Boolean caseSensitiveTokenName = optionalBoolean(tokenObject, "caseSensitiveTokenName", context);
		boolean remove = requireBoolean(tokenObject, "remove", context);
		boolean autoExtract = requireBoolean(tokenObject, "autoExtract", context);
		boolean staticValue = requireBoolean(tokenObject, "staticValue", context);
		boolean fromToString = requireBoolean(tokenObject, "fromToString", context);
		boolean promptForInput = requireBoolean(tokenObject, "promptForInput", context);
		String extractName = optionalString(tokenObject, "extractName", context);
		String grepFromString = optionalString(tokenObject, "grepFromString", context);
		String grepToString = optionalString(tokenObject, "grepToString", context);
		String value = optionalString(tokenObject, "value", context);
		return new TokenSnapshot(name, tokenLocationSet, autoExtractLocationSet, fromToExtractLocationSet,
				addIfNotExists, urlEncoded, urlDecoded, aliases, caseSensitiveTokenName, remove, autoExtract,
				staticValue, fromToString, promptForInput, extractName, grepFromString, grepToString, value);
	}

	private FilterSnapshot parseFilterSnapshot(JsonObject filterObject, String context) {
		int filterIndex = requireInt(filterObject, "filterIndex", context);
		boolean isSelected = requireBoolean(filterObject, "isSelected", context);
		if (filterIndex < 0 || filterIndex >= config.getRequestFilterList().size()) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " has out-of-range filterIndex " + filterIndex);
		}
		String[] stringLiterals = null;
		JsonElement literalsElement = filterObject.get("stringLiterals");
		if (literalsElement != null && !literalsElement.isJsonNull()) {
			if (!literalsElement.isJsonArray()) {
				throw new IllegalArgumentException(
						"Invalid setup file: " + context + " has invalid 'stringLiterals' array");
			}
			JsonArray literalsArray = literalsElement.getAsJsonArray();
			stringLiterals = new String[literalsArray.size()];
			for (int i = 0; i < literalsArray.size(); i++) {
				JsonElement literalElement = literalsArray.get(i);
				if (!isString(literalElement)) {
					throw new IllegalArgumentException(
							"Invalid setup file: " + context + " has invalid string literal at index " + i);
				}
				stringLiterals[i] = literalElement.getAsString();
			}
		}
		return new FilterSnapshot(filterIndex, isSelected, stringLiterals);
	}

	private static JsonObject requireJsonObject(JsonElement element, String context) {
		if (element == null || !element.isJsonObject()) {
			throw new IllegalArgumentException("Invalid setup file: " + context + " must be a JSON object");
		}
		return element.getAsJsonObject();
	}

	private static JsonArray requireArray(JsonElement element, String field) {
		if (element == null || !element.isJsonArray()) {
			throw new IllegalArgumentException("Invalid setup file: missing or invalid '" + field + "' array");
		}
		return element.getAsJsonArray();
	}

	private static boolean isString(JsonElement element) {
		return element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString();
	}

	private static String requireString(JsonObject object, String field, String context) {
		JsonElement element = object.get(field);
		if (!isString(element)) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " missing or invalid string field '" + field + "'");
		}
		return element.getAsString();
	}

	private static String optionalString(JsonObject object, String field, String context) {
		JsonElement element = object.get(field);
		if (element == null || element.isJsonNull()) {
			return null;
		}
		if (!isString(element)) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " has invalid string field '" + field + "'");
		}
		return element.getAsString();
	}

	private static Boolean optionalBoolean(JsonObject object, String field, String context) {
		JsonElement element = object.get(field);
		if (element == null || element.isJsonNull()) {
			return null;
		}
		if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isBoolean()) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " has invalid boolean field '" + field + "'");
		}
		return element.getAsBoolean();
	}

	private static boolean requireBoolean(JsonObject object, String field, String context) {
		Boolean value = optionalBoolean(object, field, context);
		if (value == null) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " missing required boolean field '" + field + "'");
		}
		return value;
	}

	private static int requireInt(JsonObject object, String field, String context) {
		JsonElement element = object.get(field);
		if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
			throw new IllegalArgumentException(
					"Invalid setup file: " + context + " missing or invalid integer field '" + field + "'");
		}
		return element.getAsInt();
	}

	private static <E extends Enum<E>> EnumSet<E> optionalEnumSet(JsonObject object, String field, String context,
			Class<E> enumClass) {
		JsonElement element = object.get(field);
		if (element == null || element.isJsonNull()) {
			return null;
		}
		if (!element.isJsonArray()) {
			throw new IllegalArgumentException("Invalid setup file: " + context + " has invalid '" + field + "' array");
		}
		EnumSet<E> result = EnumSet.noneOf(enumClass);
		for (JsonElement entryElement : element.getAsJsonArray()) {
			if (!isString(entryElement)) {
				throw new IllegalArgumentException(
						"Invalid setup file: " + context + " has invalid string enum value in '" + field + "'");
			}
			String name = entryElement.getAsString();
			try {
				result.add(Enum.valueOf(enumClass, name));
			} catch (IllegalArgumentException e) {
				throw new IllegalArgumentException(
						"Invalid setup file: " + context + " has unknown enum value '" + name + "' for '" + field + "'",
						e);
			}
		}
		return result;
	}

	public void pauseButtonPressed() {
		if (config.isRunning()) {
			config.setRunning(false);
			pauseButton.setText(PLAY_TEXT);
			startStopButton.setText(analyzerPausedText());
			pauseButton.setToolTipText("Currently Paused");
		} else {
			config.setRunning(true);
			pauseButton.setText(PAUSE_TEXT);
			startStopButton.setText(analyzerStartedText());
			pauseButton.setToolTipText("Currently Running");
		}
	}

	public boolean isPaused() {
		return pauseButton.getText().equals(PLAY_TEXT);
	}

	private String[] getInputArray(Component parentFrame, String message, String value) {
		String userInput = JOptionPane.showInputDialog(parentFrame, message, value);
		if (userInput == null) {
			return null;
		}
		String[] userInputParts = userInput.split(",");
		String[] inputs = new String[userInputParts.length];
		for (int i = 0; i < inputs.length; i++) {
			inputs[i] = userInputParts[i].trim();
		}
		return inputs;
	}

	@Override
	public void refreshTheme() {
		if (pauseButton.getText().equals(PLAY_TEXT)) {
			startStopButton.setText(analyzerPausedText());
		} else if (config.isRunning()) {
			startStopButton.setText(analyzerStartedText());
		} else {
			startStopButton.setText(analyzerStoppedText());
		}
	}
}
