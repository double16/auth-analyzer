package com.protect7.authanalyzer.gui.main;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Function;
import javax.swing.DefaultComboBoxModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JTextArea;
import javax.swing.JSplitPane;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.Timer;
import javax.swing.JCheckBox;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.protect7.authanalyzer.auth.AffectedToolSettings;
import com.protect7.authanalyzer.auth.AuthMaterialConfig;
import com.protect7.authanalyzer.auth.ExchangeHistory;
import com.protect7.authanalyzer.auth.ExchangeRecord;
import com.protect7.authanalyzer.auth.RefreshSendContext;
import com.protect7.authanalyzer.auth.AuthMaterial;
import com.protect7.authanalyzer.auth.JwtExpiry;
import com.protect7.authanalyzer.auth.JwtAuthFlowProvider;
import com.protect7.authanalyzer.auth.JythonAuthFlowProvider;
import com.protect7.authanalyzer.auth.HttpSender;
import com.protect7.authanalyzer.auth.LocatedToken;
import com.protect7.authanalyzer.auth.MontoyaHttpSender;
import com.protect7.authanalyzer.auth.ReflectedJythonEngine;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.util.Setting;
import com.protect7.authanalyzer.util.ThemeAware;

/**
 * Sessions tab: shows the auth sessions discovered from live traffic and lets
 * the user adjust the default JWT-style auth flow and clear the registry.
 * Sessions are refreshed live as new material is extracted.
 */
public class SessionsPanel extends JPanel implements ThemeAware {

	private static final long serialVersionUID = 1L;

	public static final String JWT_FLOW = "JWT-style (default)";
	public static final String JYTHON_FLOW = "Jython file";

	private final SessionRegistry registry;
	private final SessionRegistry.Listener registryListener = this::refreshTable;
	private boolean disposed = false;
	private final JTable sessionsTable;
	private final DefaultTableModel tableModel;
	private final JComboBox<String> authFlowCombo;
	private final JButton jythonFileButton;
	private final JTextField claimField;
	private final JButton removeSelectedButton;
	private final JButton clearButton;
	private final Map<ToolType, JCheckBox> toolCheckBoxes = new LinkedHashMap<>();
	private final JLabel statusLabel;
	private final Timer expiryTimer;
	private String lastExpirySignature;
	private final ExchangeHistory.Listener historyListener = this::refreshHistoryTable;
	private DefaultTableModel historyModel;
	private JTable historyTable;
	private JLabel historyCountLabel;
	private JTextArea historyReason;
	private JPanel requestPane;
	private JPanel responsePane;
	private JScrollPane historyScroll;
	private JSplitPane historySplit;
	private JSplitPane mainSplit;
	private long selectedHistoryId = -1;
	private boolean updatingHistory = false;

	/**
	 * Column index of the "Enabled" checkbox column (right of the Baseline column).
	 */
	static final int ENABLED_COLUMN = 1;

	public SessionsPanel() {
		this(SessionRegistry.getInstance());
	}

	static final int DEFAULT_EXPIRY_CHECK_INTERVAL_MS = 30_000;

	public SessionsPanel(SessionRegistry registry) {
		this(registry, DEFAULT_EXPIRY_CHECK_INTERVAL_MS);
	}

	SessionsPanel(SessionRegistry registry, int expiryCheckIntervalMillis) {
		super(new BorderLayout(5, 5));
		this.registry = registry;
		setBorder(new EmptyBorder(8, 8, 8, 8));

		// Restore the configured claim before any UI is wired up, so the
		// registry already extracts with the right flow on startup.
		installProvider();
		// Restore the persisted session-keeper tool selection before the
		// checkboxes below are built, so they reflect the saved choice.
		AffectedToolSettings.load();

		JPanel headerPanel = new JPanel(new BorderLayout());
		headerPanel.add(boldLabel("Sessions"), BorderLayout.NORTH);
		JLabel subtitle = new JLabel(
				"Extracted from live traffic. Auto Analyzer tabs are derived from these sessions.");
		headerPanel.add(subtitle, BorderLayout.SOUTH);

		// ---------- settings ----------
		JPanel settingsPanel = new JPanel(new GridBagLayout());
		GridBagConstraints c = new GridBagConstraints();
		c.anchor = GridBagConstraints.WEST;
		c.insets = new Insets(2, 4, 2, 4);

		c.gridx = 0;
		c.gridy = 0;
		settingsPanel.add(new JLabel("Auth flow:"), c);

		c.gridx = 1;
		authFlowCombo = new JComboBox<>(new DefaultComboBoxModel<>(new String[]{JWT_FLOW, JYTHON_FLOW}));
		authFlowCombo.setSelectedItem(JWT_FLOW);
		authFlowCombo.setToolTipText("The auth flow used to extract sessions from live traffic.");
		authFlowCombo.addActionListener(e -> onAuthFlowChanged());
		settingsPanel.add(authFlowCombo, c);

		c.gridx = 2;
		settingsPanel.add(new JLabel("Username claim:"), c);

		c.gridx = 3;
		String storedClaim = Setting.getValueAsString(Setting.Item.USERNAME_CLAIM);
		claimField = new JTextField(storedClaim == null ? "" : storedClaim.trim(), 16);
		claimField.setToolTipText(
				"JWT claim used to identify the user. Leave blank to auto-discover from common claim names "
						+ "(username, user, user_id, userId, user_name, preferred_username, login, email, sub). "
						+ "Once discovered or set, the claim is used as-is until cleared; changing it affects new extractions.");
		claimField.addActionListener(e -> onClaimChanged());
		settingsPanel.add(claimField, c);

		c.gridx = 6;
		jythonFileButton = new JButton("Choose Jython file...");
		jythonFileButton.setToolTipText("Jython auth flow file. Shown only when the Jython flow is selected.");
		jythonFileButton.setVisible(false);
		jythonFileButton.addActionListener(e -> chooseJythonFile());
		settingsPanel.add(jythonFileButton, c);

		c.gridx = 4;
		c.insets = new Insets(2, 10, 2, 2);
		removeSelectedButton = new JButton("Remove selected");
		removeSelectedButton.addActionListener(e -> removeSelected());
		settingsPanel.add(removeSelectedButton, c);

		c.gridx = 5;
		clearButton = new JButton("Clear all");
		clearButton.addActionListener(e -> clearAll());
		settingsPanel.add(clearButton, c);

		// ---------- session keeper tools ----------
		JPanel toolsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
		toolsPanel.add(new JLabel("Keep session for tools:"));
		for (ToolType tool : AffectedToolSettings.TOOLS) {
			JCheckBox checkBox = new JCheckBox(tool.name().charAt(0) + tool.name().substring(1).toLowerCase());
			checkBox.setSelected(AffectedToolSettings.isEnabled(tool));
			checkBox.setToolTipText(
					"Inject current auth material and refresh/retry on auth failure for " + tool.name());
			checkBox.addActionListener(e -> AffectedToolSettings.setEnabled(tool, checkBox.isSelected()));
			toolCheckBoxes.put(tool, checkBox);
			toolsPanel.add(checkBox);
		}

		// ---------- table ----------
		String[] columns = {"Baseline", "Enabled", "Username", "Auth token", "CSRF header", "CSRF cookie",
				"Refresh token", "Additional tokens", "Token refresh", "CSRF refresh", "Last seen"};
		tableModel = new DefaultTableModel(columns, 0) {
			private static final long serialVersionUID = 1L;

			@Override
			public boolean isCellEditable(int row, int column) {
				return false;
			}
		};
		sessionsTable = new JTable(tableModel);
		sessionsTable.getColumnModel().getColumn(0).setCellRenderer(new BaselineCellRenderer());
		sessionsTable.getColumnModel().getColumn(0).setPreferredWidth(70);
		sessionsTable.getColumnModel().getColumn(0).setMinWidth(70);
		sessionsTable.getColumnModel().getColumn(0).setMaxWidth(70);
		sessionsTable.getColumnModel().getColumn(0).setHeaderRenderer(new DefaultTableCellRenderer() {
			private static final long serialVersionUID = 1L;

			@Override
			public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
					boolean hasFocus, int row, int column) {
				super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
				setHorizontalAlignment(SwingConstants.CENTER);
				return this;
			}
		});
		sessionsTable.getColumnModel().getColumn(ENABLED_COLUMN).setPreferredWidth(80);
		sessionsTable.getColumnModel().getColumn(ENABLED_COLUMN).setMaxWidth(80);
		sessionsTable.getColumnModel().getColumn(ENABLED_COLUMN).setCellRenderer(new EnabledCellRenderer());
		sessionsTable.getColumnModel().getColumn(ENABLED_COLUMN).setHeaderRenderer(new DefaultTableCellRenderer() {
			private static final long serialVersionUID = 1L;

			@Override
			public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
					boolean hasFocus, int row, int column) {
				super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
				setHorizontalAlignment(SwingConstants.CENTER);
				return this;
			}
		});
		// Grey out disabled rows (all text columns)
		for (int i = ENABLED_COLUMN + 1; i < sessionsTable.getColumnModel().getColumnCount(); i++) {
			sessionsTable.getColumnModel().getColumn(i).setCellRenderer(new DisabledRowRenderer());
		}
		sessionsTable.setAutoCreateRowSorter(true);
		sessionsTable.setFillsViewportHeight(true);
		sessionsTable.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent event) {
				int column = sessionsTable.getColumnModel().getColumnIndexAtX(event.getX());
				if (column == 0) {
					int row = sessionsTable.rowAtPoint(event.getPoint());
					if (row >= 0) {
						int modelRow = sessionsTable.convertRowIndexToModel(row);
						String username = (String) tableModel.getValueAt(modelRow, 2);
						if (username != null) {
							registry.setBaselineUsername(username);
						}
					}
				} else if (column == ENABLED_COLUMN) {
					int row = sessionsTable.rowAtPoint(event.getPoint());
					if (row >= 0) {
						int modelRow = sessionsTable.convertRowIndexToModel(row);
						String username = (String) tableModel.getValueAt(modelRow, 2);
						if (username != null) {
							toggleEnabled(username);
						}
					}
				}
			}
		});
		JScrollPane scrollPane = new JScrollPane(sessionsTable);
		scrollPane.setBorder(null);

		statusLabel = new JLabel("0 sessions");

		JPanel top = new JPanel(new BorderLayout());
		top.add(headerPanel, BorderLayout.NORTH);
		top.add(toolsPanel, BorderLayout.CENTER);
		top.add(settingsPanel, BorderLayout.SOUTH);

		JPanel sessionsPanel = new JPanel(new BorderLayout(5, 5));
		sessionsPanel.add(top, BorderLayout.NORTH);
		sessionsPanel.add(scrollPane, BorderLayout.CENTER);
		sessionsPanel.add(statusLabel, BorderLayout.SOUTH);

		JPanel historyPanel = buildHistoryPanel();

		this.mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, sessionsPanel, historyPanel);
		this.mainSplit.setResizeWeight(0.55);
		this.mainSplit.setOneTouchExpandable(true);
		// Start high enough for the header/settings chrome plus about six
		// session rows, so the user does not have to drag the split first.
		this.mainSplit.setDividerLocation(380);
		add(this.mainSplit, BorderLayout.CENTER);
		SwingUtilities.invokeLater(() -> {
			if (disposed) {
				return;
			}
			if (this.mainSplit != null) {
				this.mainSplit.setDividerLocation(380);
			}
			if (this.historySplit != null) {
				this.historySplit.setDividerLocation(140);
			}
		});

		registry.addListener(registryListener);
		registry.getHistory().addListener(historyListener);
		refreshTable();
		refreshHistoryTable();
		expiryTimer = new Timer(expiryCheckIntervalMillis, event -> refreshIfExpiryChanged());
		expiryTimer.setRepeats(true);
		expiryTimer.start();
	}

	/**
	 * Bold heading label. Plain text with a bold font, not HTML markup: Burp's look
	 * and feel renders {@code <html>} headings literally even when the
	 * {@code html.disable} client property is cleared.
	 */
	private static JLabel boldLabel(String text) {
		JLabel label = new JLabel(text);
		label.setFont(label.getFont().deriveFont(Font.BOLD));
		return label;
	}

	/**
	 * Builds the panel under the sessions table: history table, reason, split
	 * editors.
	 */
	private JPanel buildHistoryPanel() {
		JPanel historyPanel = new JPanel(new BorderLayout(5, 5));
		JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
		toolbar.add(boldLabel("Related requests/responses"));
		historyCountLabel = new JLabel("0 exchanges");
		toolbar.add(historyCountLabel);
		JButton clearHistoryButton = new JButton("Clear");
		clearHistoryButton.setToolTipText("Clear the recorded exchanges shown here (sessions are kept).");
		clearHistoryButton.addActionListener(e -> registry.getHistory().clear());
		toolbar.add(clearHistoryButton);
		historyPanel.add(toolbar, BorderLayout.NORTH);

		String[] historyColumns = {"Time", "Username", "Kind", "Method", "Host", "Path", "Status", "Length"};
		historyModel = new DefaultTableModel(historyColumns, 0) {
			private static final long serialVersionUID = 1L;

			@Override
			public boolean isCellEditable(int row, int column) {
				return false;
			}
		};
		historyTable = new JTable(historyModel);
		historyTable.setAutoCreateRowSorter(false);
		historyTable.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
		int[] historyColumnWidths = {140, 120, 150, 70, 140, -1, 60, 70};
		for (int i = 0; i < historyColumnWidths.length; i++) {
			if (historyColumnWidths[i] > 0) {
				historyTable.getColumnModel().getColumn(i).setPreferredWidth(historyColumnWidths[i]);
			}
		}
		historyTable.getSelectionModel().addListSelectionListener(this::onHistorySelection);
		this.historyScroll = new JScrollPane(historyTable);
		this.historyScroll.setBorder(null);
		this.historyScroll.setMaximumSize(new java.awt.Dimension(Integer.MAX_VALUE, 160));

		historyReason = new JTextArea(3, 40);
		historyReason.setEditable(false);
		historyReason.setLineWrap(true);
		historyReason.setWrapStyleWord(true);
		historyReason.setText("Select an exchange to see why it is shown here.");
		JScrollPane reasonScroll = new JScrollPane(historyReason);
		reasonScroll.setPreferredSize(new java.awt.Dimension(0, 64));
		reasonScroll.setBorder(javax.swing.BorderFactory.createTitledBorder("Why this request is shown"));

		requestPane = new JPanel(new BorderLayout());
		requestPane.add(boldLabel("Request"), BorderLayout.NORTH);
		requestPane.add(new JLabel("Select an exchange to view the request."), BorderLayout.CENTER);
		responsePane = new JPanel(new BorderLayout());
		responsePane.add(boldLabel("Response"), BorderLayout.NORTH);
		responsePane.add(new JLabel("Select an exchange to view the response."), BorderLayout.CENTER);
		JSplitPane editorSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, requestPane, responsePane);
		editorSplit.setResizeWeight(0.5);
		editorSplit.setOneTouchExpandable(true);

		JPanel bottom = new JPanel(new BorderLayout(5, 5));
		bottom.setMinimumSize(new java.awt.Dimension(0, 160));
		bottom.add(reasonScroll, BorderLayout.NORTH);
		bottom.add(editorSplit, BorderLayout.CENTER);

		// Bound the history table to a short strip so the reason line and the
		// Request/Response split get most of the height instead of the table.
		this.historySplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, this.historyScroll, bottom);
		this.historySplit.setResizeWeight(0.35);
		this.historySplit.setDividerLocation(140);
		this.historySplit.setOneTouchExpandable(true);
		historyPanel.add(this.historySplit, BorderLayout.CENTER);
		return historyPanel;
	}

	JTable historyTable() {
		return historyTable;
	}

	JTextArea historyReasonArea() {
		return historyReason;
	}

	JSplitPane historySplit() {
		return historySplit;
	}

	JSplitPane mainSplit() {
		return mainSplit;
	}

	JScrollPane historyScroll() {
		return historyScroll;
	}

	private void onHistorySelection(ListSelectionEvent event) {
		if (updatingHistory || event.getValueIsAdjusting()) {
			return;
		}
		int viewRow = historyTable.getSelectedRow();
		if (viewRow < 0) {
			selectedHistoryId = -1;
			clearHistoryDetail();
			return;
		}
		List<ExchangeRecord> snapshot = registry.getHistory().snapshot();
		if (viewRow >= snapshot.size()) {
			return;
		}
		showHistoryRecord(snapshot.get(viewRow));
	}

	/**
	 * Rebuilds the history table on the EDT, preserving the selected record by id.
	 */
	public void refreshHistoryTable() {
		if (disposed) {
			return;
		}
		if (SwingUtilities.isEventDispatchThread()) {
			updateHistoryTable();
		} else {
			SwingUtilities.invokeLater(() -> {
				if (!disposed) {
					updateHistoryTable();
				}
			});
		}
	}

	private void updateHistoryTable() {
		List<ExchangeRecord> snapshot = registry.getHistory().snapshot();
		updatingHistory = true;
		try {
			historyModel.setRowCount(0);
			for (ExchangeRecord record : snapshot) {
				historyModel.addRow(historyRow(record));
			}
			historyCountLabel.setText(snapshot.size() + (snapshot.size() == 1 ? " exchange" : " exchanges"));
			int restoreRow = -1;
			for (int i = 0; i < snapshot.size(); i++) {
				if (snapshot.get(i).id() == selectedHistoryId) {
					restoreRow = i;
					break;
				}
			}
			if (restoreRow >= 0) {
				historyTable.setRowSelectionInterval(restoreRow, restoreRow);
			} else {
				selectedHistoryId = -1;
				historyTable.clearSelection();
				clearHistoryDetail();
			}
		} finally {
			updatingHistory = false;
		}
	}

	private Object[] historyRow(ExchangeRecord record) {
		HttpRequest request = record.request();
		HttpResponse response = record.response();
		return new Object[]{formatTime(record.capturedAt()), record.username(), record.kind().label(),
				safe(() -> request.method()),
				safe(() -> request.httpService() == null ? null : request.httpService().host()),
				safe(() -> request.pathWithoutQuery()), response == null ? "—" : String.valueOf(response.statusCode()),
				response == null ? "—" : safe(() -> String.valueOf(response.toByteArray().getBytes().length))};
	}

	private static String safe(java.util.function.Supplier<String> supplier) {
		try {
			String value = supplier.get();
			return value == null || value.isBlank() ? "—" : value;
		} catch (Exception e) {
			return "—";
		}
	}

	private void showHistoryRecord(ExchangeRecord record) {
		selectedHistoryId = record.id();
		historyReason.setText(record.reason());
		if (AuthAnalyzerExtension.api == null) {
			setPanePlaceholder(requestPane, "Request", "No Burp UI available.");
			setPanePlaceholder(responsePane, "Response", "No Burp UI available.");
			return;
		}
		try {
			HttpRequestEditor requestEditor = AuthAnalyzerExtension.api.userInterface()
					.createHttpRequestEditor(EditorOptions.READ_ONLY);
			requestEditor.setRequest(record.request());
			requestPane.removeAll();
			requestPane.add(boldLabel("Request"), BorderLayout.NORTH);
			requestPane.add(requestEditor.uiComponent(), BorderLayout.CENTER);
			requestPane.revalidate();
			requestPane.repaint();
		} catch (Exception e) {
			setPanePlaceholder(requestPane, "Request", "Request editor unavailable.");
		}
		if (record.response() == null) {
			setPanePlaceholder(responsePane, "Response", "No response captured for this exchange.");
			return;
		}
		try {
			HttpResponseEditor responseEditor = AuthAnalyzerExtension.api.userInterface()
					.createHttpResponseEditor(EditorOptions.READ_ONLY);
			responseEditor.setResponse(record.response());
			responsePane.removeAll();
			responsePane.add(boldLabel("Response"), BorderLayout.NORTH);
			responsePane.add(responseEditor.uiComponent(), BorderLayout.CENTER);
			responsePane.revalidate();
			responsePane.repaint();
		} catch (Exception e) {
			setPanePlaceholder(responsePane, "Response", "Response editor unavailable.");
		}
	}

	private void clearHistoryDetail() {
		historyReason.setText("Select an exchange to see why it is shown here.");
		setPanePlaceholder(requestPane, "Request", "Select an exchange to view the request.");
		setPanePlaceholder(responsePane, "Response", "Select an exchange to view the response.");
	}

	private static void setPanePlaceholder(JPanel pane, String title, String text) {
		pane.removeAll();
		pane.add(boldLabel(title), BorderLayout.NORTH);
		pane.add(new JLabel(text), BorderLayout.CENTER);
		pane.revalidate();
		pane.repaint();
	}

	JCheckBox toolCheckBox(ToolType tool) {
		return toolCheckBoxes.get(tool);
	}

	/**
	 * Timer callback (on the EDT): refreshes the table only when a token's expiry
	 * state changed since the last render, so tokens expiring without new traffic
	 * gain the tombstone marker without rebuilding the table on every tick.
	 */
	private void refreshIfExpiryChanged() {
		if (disposed) {
			return;
		}
		String signature = expirySignature(registry.getSessions(), Instant.now());
		if (!signature.equals(lastExpirySignature)) {
			refreshTable();
		}
	}

	/** Signature of the per-token expiry flags for the given materials. */
	private static String expirySignature(List<AuthMaterial> materials, Instant now) {
		StringBuilder signature = new StringBuilder();
		for (AuthMaterial material : materials) {
			signature.append(material.getUsername()).append(':')
					.append(JwtExpiry.isExpired(material.getAuthToken(), now)).append(',')
					.append(material
							.getCsrfHeaderToken().map(token -> JwtExpiry.isExpired(token.value(), now)).orElse(false))
					.append(',')
					.append(material.getCsrfCookieToken().map(token -> JwtExpiry.isExpired(token.value(), now))
							.orElse(false))
					.append(',')
					.append(material.getRefreshToken().map(value -> JwtExpiry.isExpired(value, now)).orElse(false))
					.append(';');
		}
		return signature.toString();
	}

	/** Unregisters from the registry so no stale callbacks fire. */
	public void dispose() {
		disposed = true;
		if (expiryTimer != null) {
			expiryTimer.stop();
		}
		registry.removeListener(registryListener);
		registry.getHistory().removeListener(historyListener);
	}

	private void onAuthFlowChanged() {
		Object selected = authFlowCombo.getSelectedItem();
		boolean jython = JYTHON_FLOW.equals(selected);
		if (jythonFileButton != null) {
			jythonFileButton.setVisible(jython);
		}
		if (!jython) {
			installJwtProvider();
			return;
		}
		String path = Setting.getValueAsString(Setting.Item.JYTHON_AUTH_FLOW_FILE);
		if (path == null || path.isBlank()) {
			showJythonError("No Jython file chosen yet. Use \"Choose Jython file...\" to pick one.");
			return;
		}
		installJythonProvider(Path.of(path.trim()));
	}

	private void chooseJythonFile() {
		javax.swing.JFileChooser chooser = new javax.swing.JFileChooser();
		chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("Python files", "py"));
		if (chooser.showOpenDialog(this) == javax.swing.JFileChooser.APPROVE_OPTION
				&& chooser.getSelectedFile() != null) {
			Path path = chooser.getSelectedFile().toPath();
			Setting.setValue(Setting.Item.JYTHON_AUTH_FLOW_FILE, path.toString());
			installJythonProvider(path);
		}
	}

	private void installJythonProvider(Path path) {
		if (!Files.isRegularFile(path)) {
			showJythonError("Jython file not found: " + path);
			return;
		}
		try {
			HttpSender sender = AuthAnalyzerExtension.api == null
					? null
					: new MontoyaHttpSender(AuthAnalyzerExtension.api,
							sent -> recordRefreshSend(sent, ExchangeRecord.Source.SCRIPT_SEND, "the Jython flow"));
			registry.setProvider(new JythonAuthFlowProvider(path, new ReflectedJythonEngine(), sender));
		} catch (Exception e) {
			showJythonError("Could not load Jython flow (" + e.getMessage() + "). Falling back to the JWT flow.");
			installJwtProvider();
		}
	}

	/**
	 * Records a refresh send made while a {@link RefreshSendContext} is active
	 * (Jython script sends and JWT template replays alike). Sends without a context
	 * are not refresh sends and are not recorded.
	 */
	private void recordRefreshSend(HttpRequestResponse sent, ExchangeRecord.Source source, String flowLabel) {
		RefreshSendContext.current()
				.ifPresent(context -> registry.getHistory().record(context.kind(), source, context.username(),
						"Request made by " + flowLabel + " while refreshing the "
								+ (context.kind() == ExchangeRecord.Kind.AUTH_REFRESH ? "auth token" : "CSRF token")
								+ " for " + context.username() + ".",
						sent));
	}

	private void showJythonError(String message) {
		javax.swing.JOptionPane.showMessageDialog(this, message, "Jython flow", JOptionPane.WARNING_MESSAGE);
		if (authFlowCombo != null && !JYTHON_FLOW.equals(authFlowCombo.getSelectedItem())) {
			return;
		}
		if (authFlowCombo != null) {
			authFlowCombo.setSelectedItem(JWT_FLOW);
		}
	}

	private void installJwtProvider() {
		String storedClaim = Setting.getValueAsString(Setting.Item.USERNAME_CLAIM);
		String claim = storedClaim == null ? "" : storedClaim.trim();
		AuthMaterialConfig jwtConfig = claim.isEmpty()
				? AuthMaterialConfig.defaults()
				: AuthMaterialConfig.defaults().withUsernameClaim(claim);
		Function<HttpRequest, HttpRequestResponse> jwtSender = AuthAnalyzerExtension.api == null
				? null
				: request -> AuthAnalyzerExtension.api.http().sendRequest(request);
		JwtAuthFlowProvider provider = new JwtAuthFlowProvider(jwtConfig, jwtSender,
				sent -> recordRefreshSend(sent, ExchangeRecord.Source.JWT_SEND, "the JWT flow"));
		provider.setDiscoveryListener(discovered -> {
			Setting.setValue(Setting.Item.USERNAME_CLAIM, discovered);
			if (claimField != null) {
				if (SwingUtilities.isEventDispatchThread()) {
					claimField.setText(discovered);
				} else {
					SwingUtilities.invokeLater(() -> claimField.setText(discovered));
				}
			}
		});
		registry.setProvider(provider);
	}

	/**
	 * Installs the provider for the stored claim: an unset (blank) claim enables
	 * discovery, an explicit claim disables it. Discovery writes the claim back to
	 * the setting and fills the field.
	 */
	private void installProvider() {
		installJwtProvider();
	}

	private void onClaimChanged() {
		String claim = claimField.getText() == null ? "" : claimField.getText().trim();
		claimField.setText(claim);
		Setting.setValue(Setting.Item.USERNAME_CLAIM, claim);
		if (!JYTHON_FLOW.equals(authFlowCombo.getSelectedItem())) {
			installProvider();
		}
	}

	private void removeSelected() {
		int selectedRow = sessionsTable.getSelectedRow();
		if (selectedRow >= 0) {
			String username = (String) tableModel.getValueAt(sessionsTable.convertRowIndexToModel(selectedRow), 2);
			registry.remove(username);
		}
	}

	private void clearAll() {
		int choice = JOptionPane.showConfirmDialog(this, "Clear all discovered sessions?", "Clear sessions",
				JOptionPane.YES_NO_OPTION);
		if (choice == JOptionPane.YES_OPTION) {
			registry.clear();
		}
	}

	/**
	 * Rebuilds the table from the registry. Called from the registry listener
	 * (EDT-safe).
	 */
	public void refreshTable() {
		if (disposed) {
			return;
		}
		if (SwingUtilities.isEventDispatchThread()) {
			updateTable();
		} else {
			SwingUtilities.invokeLater(() -> {
				if (!disposed) {
					updateTable();
				}
			});
		}
	}

	private void updateTable() {
		tableModel.setRowCount(0);
		List<AuthMaterial> materials = registry.getSessions();
		Instant now = Instant.now();
		lastExpirySignature = expirySignature(materials, now);
		String baselineUsername = registry.getBaselineUsername().orElse(null);
		for (AuthMaterial material : materials) {
			tableModel.addRow(new Object[]{baselineUsername != null && baselineUsername.equals(material.getUsername()),
					!registry.isDisabled(material.getUsername()), material.getUsername(),
					maskedWithExpiry(material.getAuthToken(), now),
					material.getCsrfHeaderToken().map(token -> maskedWithExpiry(token.value(), now)).orElse("—"),
					material.getCsrfCookieToken().map(token -> maskedWithExpiry(token.value(), now)).orElse("—"),
					material.getRefreshToken().map(value -> maskedWithExpiry(value, now)).orElse("—"),
					additionalTokensCell(material.getAdditionalTokens(), now),
					material.getTokenRefreshPath().orElse("—"), material.getCsrfRefreshPath().orElse("—"),
					formatTime(material.getLastSeenAt())});
		}
		statusLabel.setText(materials.size() + (materials.size() == 1 ? " session" : " sessions"));
	}

	private static String additionalTokensCell(List<LocatedToken> tokens, Instant now) {
		if (tokens == null || tokens.isEmpty()) {
			return "—";
		}
		return tokens.stream().map(token -> maskedWithExpiry(token.value(), now))
				.collect(java.util.stream.Collectors.joining("; "));
	}

	/**
	 * Shows the first 4 and last 4 characters of a token so it can be identified in
	 * other places. Tokens too short to mask safely are hidden entirely.
	 */
	private static String masked(String token) {
		if (token == null || token.isBlank()) {
			return "—";
		}
		String value = token.trim();
		if (value.length() <= 8) {
			return "**** (" + value.length() + " chars)";
		}
		return value.substring(0, 4) + "..." + value.substring(value.length() - 4);
	}

	/**
	 * Masked token with {@code 💀} appended when it is a JWT whose {@code exp} is
	 * at or before {@code now}. The marker is derived from the stored token, so a
	 * replacement token clears it whenever the new token is not expired.
	 */
	private static String maskedWithExpiry(String token, Instant now) {
		String masked = masked(token);
		return "—".equals(masked) || !JwtExpiry.isExpired(token, now) ? masked : masked + " 💀";
	}

	private static String formatTime(Instant instant) {
		if (instant == null) {
			return "—";
		}
		return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").format(instant.atZone(ZoneId.systemDefault()));
	}

	@Override
	public void refreshTheme() {
		setOpaque(true);
	}

	/**
	 * Toggles the enabled flag for the given session. The baseline session cannot
	 * be disabled: a dialog explains that another session must be chosen as the
	 * baseline first, and the checkbox stays checked.
	 */
	private void toggleEnabled(String username) {
		boolean currentlyDisabled = registry.isDisabled(username);
		if (!currentlyDisabled) {
			// disabling
			if (username.equals(registry.getBaselineUsername().orElse(null))) {
				JOptionPane.showMessageDialog(this,
						"The baseline session cannot be disabled. Select another session as the baseline first.",
						"Baseline session", JOptionPane.WARNING_MESSAGE);
				return;
			}
			registry.setEnabled(username, false);
		} else {
			registry.setEnabled(username, true);
		}
	}

	/** Cell renderer for text columns that greys out disabled rows. */
	private static class DisabledRowRenderer extends DefaultTableCellRenderer {

		private static final long serialVersionUID = 1L;

		@Override
		public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus,
				int row, int column) {
			super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
			if (isRowDisabled(table, row)) {
				setForeground(isSelected ? new Color(0x90, 0x90, 0x90) : new Color(0x70, 0x70, 0x70));
			}
			return this;
		}
	}

	/**
	 * Cell renderer that paints a checkbox for the enabled column. Checked means
	 * enabled; the box is greyed out when the row is disabled.
	 */
	private static class EnabledCellRenderer extends DefaultTableCellRenderer {

		private static final long serialVersionUID = 1L;

		@Override
		public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus,
				int row, int column) {
			boolean enabled = value == null || Boolean.TRUE.equals(value);
			JCheckBox checkBox = new JCheckBox();
			checkBox.setSelected(enabled);
			checkBox.setOpaque(false);
			checkBox.setForeground(isSelected ? table.getSelectionForeground() : table.getForeground());
			checkBox.setBackground(table.getBackground());
			if (isRowDisabled(table, row)) {
				checkBox.setForeground(new Color(0x70, 0x70, 0x70));
			}
			return checkBox;
		}
	}

	/** True when the model row for the given view row is a disabled session. */
	private static boolean isRowDisabled(JTable table, int viewRow) {
		int modelRow = table.convertRowIndexToModel(viewRow);
		if (modelRow < 0) {
			return false;
		}
		Object value = table.getModel().getValueAt(modelRow, ENABLED_COLUMN);
		return value instanceof Boolean && !Boolean.TRUE.equals(value);
	}

	/**
	 * Cell renderer that paints a radio button for the baseline column. The
	 * selected state comes from the model value ({@code Boolean.TRUE}).
	 */
	private static class BaselineCellRenderer extends DefaultTableCellRenderer {

		private static final long serialVersionUID = 1L;

		private boolean selected = false;

		@Override
		public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus,
				int row, int column) {
			super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
			this.selected = Boolean.TRUE.equals(value);
			setText("");
			return this;
		}

		@Override
		protected void paintComponent(Graphics g) {
			super.paintComponent(g);
			int size = 14;
			int x = (getWidth() - size) / 2;
			int y = (getHeight() - size) / 2;
			Graphics2D g2 = (Graphics2D) g.create();
			g2.setColor(getForeground());
			g2.drawOval(x, y, size, size);
			if (selected) {
				g2.fillOval(x + 3, y + 3, size - 6, size - 6);
			}
			g2.dispose();
		}
	}
}
