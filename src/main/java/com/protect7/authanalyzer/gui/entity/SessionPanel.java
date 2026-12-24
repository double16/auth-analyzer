package com.protect7.authanalyzer.gui.entity;

import java.awt.Component;
import java.awt.Desktop;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.net.URISyntaxException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JSeparator;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.gui.dialog.MatchAndReplaceDialog;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.gui.util.HintCheckBox;
import com.protect7.authanalyzer.gui.util.PlaceholderTextArea;
import com.protect7.authanalyzer.gui.util.PlaceholderTextField;
import com.protect7.authanalyzer.util.GenericHelper;
import com.protect7.authanalyzer.util.Globals;

public class SessionPanel extends JPanel {

	private static final long serialVersionUID = 1L;
	private final int textFieldWidth = 70;
	private String sessionName = "";
	private final PlaceholderTextArea headersToReplaceText = new PlaceholderTextArea(3, textFieldWidth);
	private final HintCheckBox addIfMissing;
	private final HintCheckBox removeHeaders;
	private final JCheckBox filterRequestsWithSameHeader;
	private final HintCheckBox restrictToScope;
	private final HintCheckBox testCors;
	private final JLabel headerToRemoveLabel = new JLabel("Header(s) to Remove");
	private final PlaceholderTextArea headersToRemoveText = new PlaceholderTextArea(3, textFieldWidth);
	private final JLabel restrictToScopeLabel = new JLabel("Restrict to Scope");
	private final PlaceholderTextField restrictToScopeText = new PlaceholderTextField();
	private final JButton addTokenButton;
	private final JButton matchAndReplaceButton;
	private final JButton infoButton;
	private final JButton revertToAutoButton = new JButton("Revert to auto");
	private JPanel buttonPanel;
	private final JPanel sessionPanel = new JPanel();
	private boolean autoManagedMode = false;
	private boolean manualOverride = false;
	private boolean manuallyEditable = false;
	private boolean suppressManualNotifications = false;
	private Runnable manualChangeListener;
	private Runnable revertToAutoListener;
	private final StatusPanel statusPanel = new StatusPanel();
	private final GridBagConstraints c = new GridBagConstraints();
	private final ArrayList<TokenPanel> tokenPanels = new ArrayList<>();
	private List<MatchAndReplace> matchAndReplaceList = new ArrayList<>();
	private final MainPanel mainPanel;

	public SessionPanel(String sessionName, MainPanel mainPanel) {
		this.sessionName = sessionName;
		this.mainPanel = mainPanel;
		// Left-align the form instead of FlowLayout's default centring, so widening
		// the Sessions tab does not push the form away from the left edge.
		setLayout(new FlowLayout(FlowLayout.LEFT, 0, 0));
		sessionPanel.setLayout(new GridBagLayout());
		c.gridx = 0;
		c.anchor = GridBagConstraints.WEST;
		c.fill = GridBagConstraints.HORIZONTAL;
		c.gridwidth = 4;
		c.weighty = 1;

		statusPanel.setVisible(false);
		add(statusPanel, c);
		setupContextMenu();

		JLabel headerToReplaceLabel = new JLabel("Header(s) to Replace");
		c.gridy = 0;
		sessionPanel.add(headerToReplaceLabel, c);
		headersToReplaceText.setAlignmentX(Component.LEFT_ALIGNMENT);
		headersToReplaceText.setPlaceholder("Cookie: session=d3c2b484-5fed-11eb-ae93-0242ac130002");
		c.gridy++;
		sessionPanel.add(headersToReplaceText, c);
		headersToReplaceText.setToolTipText(
				"eg:\nCookie: session=06q7c9fj33rhb72f6qb60f52s6\nCookie: csrf=somevalue\nAnyHeader: key=value\n\nCookie lines replace only the listed cookies that are present and keep all other cookies; check Add if Missing to add absent ones.\nA Cookie line with a bare name (without =) removes that cookie.");
		addIfMissing = new HintCheckBox("Add if Missing", false,
				"Add headers and cookies from Header(s) to Replace when they are absent from the request. Without this, only present headers and cookies are replaced.");
		c.gridx = 0;
		c.gridwidth = 1;
		c.insets = new Insets(5, 0, 0, 20);
		c.gridy++;
		sessionPanel.add(addIfMissing, c);
		removeHeaders = new HintCheckBox("Remove Header(s)", false, "The defined Headers will be removed");
		c.gridx = 1;
		sessionPanel.add(removeHeaders, c);

		filterRequestsWithSameHeader = new JCheckBox("Filter requests with same header(s)", false);
		c.gridx = 2;
		// sessionPanel.add(filterRequestsWithSameHeader, c);
		restrictToScope = new HintCheckBox("Restrict to Scope", false,
				"Session will only be repeated for defined Scope / Path");
		c.gridx = 2;
		sessionPanel.add(restrictToScope, c);

		// testCors = new JCheckBox("Test CORS", false);
		testCors = new HintCheckBox("Test CORS", false, "HTTP Method will be set to OPTIONS");
		c.gridx = 3;
		sessionPanel.add(testCors, c);

		c.gridwidth = 4;
		c.gridx = 0;
		c.gridy++;
		headerToRemoveLabel.setVisible(false);
		sessionPanel.add(headerToRemoveLabel, c);
		c.gridy++;
		c.insets = new Insets(0, 0, 0, 0);
		headersToRemoveText.setPlaceholder("Cookie: sessionCookie");
		headersToRemoveText.setToolTipText(
				"eg:\nAuthorization:\nCookie: sessionCookie\n\nA Cookie line with a named cookie (with or without =value) removes only that cookie and keeps all other cookies. A bare Cookie: line removes the whole Cookie header.");
		headersToRemoveText.setVisible(false);
		sessionPanel.add(headersToRemoveText, c);
		removeHeaders.addActionListener(e -> updateGui());

		c.gridy++;
		c.insets = new Insets(5, 0, 0, 0);
		restrictToScopeLabel.setVisible(false);
		sessionPanel.add(restrictToScopeLabel, c);
		c.gridy++;
		c.insets = new Insets(0, 0, 0, 0);
		restrictToScopeText.setPlaceholder("https://restrict_to_this.domain/restrict/to/this/path");
		restrictToScopeText.setVisible(false);
		sessionPanel.add(restrictToScopeText, c);
		restrictToScope.addActionListener(e -> updateGui());

		c.gridy++;
		c.insets = new Insets(5, 0, 0, 0);
		sessionPanel.add(new JSeparator(), c);

		buttonPanel = new JPanel();
		addTokenButton = new JButton("Add Parameter");
		addTokenButton.addActionListener(e -> addToken());
		buttonPanel.add(addTokenButton);
		matchAndReplaceButton = new JButton("Match and Replace");
		matchAndReplaceButton.addActionListener(e -> new MatchAndReplaceDialog(this));
		buttonPanel.add(matchAndReplaceButton);
		infoButton = new JButton("?");
		infoButton.addActionListener(e -> {

			try {
				Desktop.getDesktop().browse(new URI(Globals.URL_GITHUB_PARAMETER_HELP));
			} catch (Exception e1) {
				JOptionPane.showMessageDialog(this, "Browser can not be opened.", "Error", JOptionPane.WARNING_MESSAGE);
			}
		});
		buttonPanel.add(infoButton);
		revertToAutoButton.addActionListener(e -> {
			if (revertToAutoListener != null) {
				revertToAutoListener.run();
			}
		});
		buttonPanel.add(revertToAutoButton);
		revertToAutoButton.setEnabled(false);
		c.gridy++;
		c.fill = GridBagConstraints.VERTICAL;
		sessionPanel.add(buttonPanel, c);
		c.insets = new Insets(0, 0, 0, 0);
		add(sessionPanel);
		DocumentListener manualDocumentListener = new DocumentListener() {
			@Override
			public void insertUpdate(DocumentEvent e) {
				notifyManualChange();
			}

			@Override
			public void removeUpdate(DocumentEvent e) {
				notifyManualChange();
			}

			@Override
			public void changedUpdate(DocumentEvent e) {
				notifyManualChange();
			}
		};
		headersToReplaceText.getDocument().addDocumentListener(manualDocumentListener);
		headersToRemoveText.getDocument().addDocumentListener(manualDocumentListener);
		restrictToScopeText.getDocument().addDocumentListener(manualDocumentListener);
		removeHeaders.addActionListener(e -> notifyManualChange());
		addIfMissing.addActionListener(e -> notifyManualChange());
		filterRequestsWithSameHeader.addActionListener(e -> notifyManualChange());
		restrictToScope.addActionListener(e -> notifyManualChange());
		testCors.addActionListener(e -> notifyManualChange());
	}

	private void notifyManualChange() {
		if (!autoManagedMode || suppressManualNotifications || manualChangeListener == null) {
			return;
		}
		manualChangeListener.run();
	}

	public void setManualChangeListener(Runnable manualChangeListener) {
		this.manualChangeListener = manualChangeListener;
	}

	public void setRevertToAutoListener(Runnable revertToAutoListener) {
		this.revertToAutoListener = revertToAutoListener;
	}

	public void setSuppressManualNotifications(boolean suppressManualNotifications) {
		this.suppressManualNotifications = suppressManualNotifications;
	}

	public boolean isManualOverride() {
		return manualOverride;
	}

	public void setManualOverride(boolean manualOverride) {
		this.manualOverride = manualOverride;
		setAutoManagedMode(autoManagedMode);
	}

	/**
	 * Removes all token panels added to this session (used when restoring a saved
	 * override).
	 */
	public void removeAllTokenPanels() {
		for (TokenPanel tokenPanel : new ArrayList<>(tokenPanels)) {
			sessionPanel.remove(tokenPanel);
		}
		tokenPanels.clear();
		revalidate();
	}

	public JButton getRevertToAutoButton() {
		return revertToAutoButton;
	}

	public JButton getAddTokenButton() {
		return addTokenButton;
	}

	public JButton getMatchAndReplaceButton() {
		return matchAndReplaceButton;
	}

	public boolean isEditable() {
		return headersToReplaceText.isEditable() && headersToRemoveText.isEditable();
	}

	/**
	 * Marks an auto-managed panel (the {@code unauth}/{@code invalid} tabs) as
	 * editable before any manual edit, so the first keystroke or toggle can freeze
	 * it. Per-session auto tabs keep {@code false} and stay read-only.
	 */
	public void setManuallyEditable(boolean manuallyEditable) {
		this.manuallyEditable = manuallyEditable;
		setAutoManagedMode(autoManagedMode);
	}

	private void updateGui() {
		if (removeHeaders.isSelected()) {
			headerToRemoveLabel.setVisible(true);
			headersToRemoveText.setVisible(true);
		} else {
			headerToRemoveLabel.setVisible(false);
			headersToRemoveText.setVisible(false);
		}
		if (restrictToScope.isSelected()) {
			restrictToScopeLabel.setVisible(true);
			restrictToScopeText.setVisible(true);
		} else {
			restrictToScopeLabel.setVisible(false);
			restrictToScopeText.setVisible(false);
		}
		revalidate();
		mainPanel.updateDividerLocation();
	}

	public void updateMatchAndReplaceButtonText() {
		if (!matchAndReplaceList.isEmpty()) {
			matchAndReplaceButton.setText("Match and Replace (" + matchAndReplaceList.size() + ")");
		} else {
			matchAndReplaceButton.setText("Match and Replace");
		}
	}

	public void setRunning() {
		statusPanel.setVisible(true);
		sessionPanel.setVisible(false);
	}

	public void setStopped() {
		statusPanel.setVisible(false);
		sessionPanel.setVisible(true);
	}

	private TokenPanel addToken() {
		TokenPanel tokenPanel = new TokenPanel();
		if (!tokenPanels.isEmpty()) {
			tokenPanel.setHeaderVisible(false);
		}
		tokenPanels.add(tokenPanel);
		c.gridy++;
		sessionPanel.add(tokenPanel, c);
		sessionPanel.revalidate();

		tokenPanel.getRemoveButton().addActionListener(e -> {
			sessionPanel.remove(tokenPanel);
			tokenPanels.remove(tokenPanel);
			if (!tokenPanels.isEmpty()) {
				tokenPanels.getFirst().setHeaderVisible(true);
			}
			revalidate();
			mainPanel.updateDividerLocation();
			notifyManualChange();
		});
		mainPanel.updateDividerLocation();
		notifyManualChange();
		return tokenPanel;
	}

	public TokenPanel addToken(String name) {
		boolean wasSuppressed = suppressManualNotifications;
		suppressManualNotifications = true;
		TokenPanel tokenPanel = addToken();
		suppressManualNotifications = wasSuppressed;
		tokenPanel.setTokenName(name);
		// Set Token Extract Field Name as well
		tokenPanel.setAutoExtractFieldName(name);
		notifyManualChange();
		return tokenPanel;
	}

	public TokenPanel addToken(Token token) {
		boolean wasSuppressed = suppressManualNotifications;
		suppressManualNotifications = true;
		TokenPanel tokenPanel = addToken(token.getName());
		suppressManualNotifications = wasSuppressed;
		tokenPanel.setTokenLocationSet(token.getTokenLocationSet());
		tokenPanel.setTokenLocationSet(token.getTokenLocationSet());
		tokenPanel.setAutoExtractLocationSet(token.getAutoExtractLocationSet());
		tokenPanel.setFromToExtractLocationSet(token.getFromToExtractLocationSet());
		tokenPanel.setCaseSensitiveTokenName(token.isCaseSensitiveTokenName());
		tokenPanel.setIsRemoveToken(token.isRemove());
		tokenPanel.setAddTokenIfNotExists(token.isAddIfNotExists());
		tokenPanel.setUrlEncoded(token.isUrlEncoded());
		tokenPanel.setUrlDecoded(token.isUrlDecoded());
		tokenPanel.setAliases(token.getAliases());
		if (token.isAutoExtract()) {
			tokenPanel.setAutoExtractFieldName(token.getExtractName());
		}
		if (token.isStaticValue()) {
			tokenPanel.setStaticTokenValue(token.getRawValue());
		}
		if (token.isFromToString()) {
			tokenPanel.setFromToString(token.getGrepFromString(), token.getGrepToString());
		}
		if (token.isPromptForInput()) {
			tokenPanel.setPromptForInput();
		}
		notifyManualChange();
		return tokenPanel;
	}

	public boolean tokensValid() {
		ArrayList<String> tokenNames = new ArrayList<>();
		for (TokenPanel tokenPanel : tokenPanels) {
			tokenPanel.setDefaultColorAllTextFields();
			// Token Name can not be empty
			if (tokenPanel.getTokenName().isEmpty()) {
				tokenPanel.setRedColorNameTextField();
				showValidationFailedDialog(
						"You are not allowed to use empty parameter names\nAffected Session: " + getSessionName());
				return false;
			}
			// Extract Field Name can not be empty (if selected)
			if (tokenPanel.isAutoExtract() && tokenPanel.getAutoExtractFieldName().isEmpty()) {
				tokenPanel.setRedColorGenericTextField();
				showValidationFailedDialog(
						"You are not allowed to use an empty \"Extract Field Name\"\nAffected Session: "
								+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
				return false;
			}
			// From To String must be in correct format (if selected)
			if (tokenPanel.isFromToString() && tokenPanel.getFromToStringArray() == null) {
				tokenPanel.setRedColorGenericTextField();
				showValidationFailedDialog("\"From To String\" not correctly formatted\nAffected Session: "
						+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
				tokenPanel.setGenericTextFieldText("from [] to []");
				return false;
			}
			// Check for duplicated Names
			if (tokenNames.contains(tokenPanel.getTokenName())) {
				tokenPanel.setRedColorNameTextField();
				showValidationFailedDialog("You are not allowed to use duplicated parameter names\nAffected Session: "
						+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
				return false;
			}
			tokenNames.add(tokenPanel.getTokenName());
		}
		return true;
	}

	public boolean isHeaderValid() {
		headersToReplaceText.setBackground(UIManager.getColor("TextArea.background"));
		// Allow empty header
		if (headersToReplaceText.getText().isEmpty()) {
			return true;
		}
		boolean valid = true;
		String[] headerLines = headersToReplaceText.getText().replace("\r", "").split("\n");
		if (headerLines.length == 0) {
			valid = false;
		}
		for (String header : headerLines) {
			String[] keyValueSplit = header.split(":");
			if (keyValueSplit.length < 2) {
				valid = false;
				break;
			}
			if (keyValueSplit[0].trim().equalsIgnoreCase("Cookie")) {
				int valueIndex = header.indexOf(":");
				String remainder = header.substring(valueIndex + 1);
				for (String part : remainder.split(";")) {
					String segment = part.trim();
					if (segment.isEmpty()) {
						continue;
					}
					int eqIndex = segment.indexOf("=");
					String name = eqIndex == -1 ? segment : segment.substring(0, eqIndex).trim();
					if (name.isEmpty()) {
						valid = false;
						break;
					}
				}
				if (!valid) {
					break;
				}
			}
		}
		if (!valid) {
			showValidationFailedDialog(
					"The definied Header(s) to replace are not valid. \nAffected Session: " + getSessionName());
			headersToReplaceText.setBackground(GenericHelper.getErrorBgColor());
			return false;
		} else {
			return true;
		}
	}

	public boolean isScopeValid() {
		restrictToScopeText.setBackground(UIManager.getColor("TextArea.background"));
		if (restrictToScope.isSelected()) {
			try {
				new URI(restrictToScopeText.getText());
			} catch (URISyntaxException e) {
				showValidationFailedDialog(
						"The definied scope URL is not valid\nAffected Session: " + getSessionName());
				restrictToScopeText.setBackground(GenericHelper.getErrorBgColor());
				return false;
			}
		}
		return true;
	}

	public void setMatchAndReplaceList(List<MatchAndReplace> matchAndReplaceList) {
		this.matchAndReplaceList = matchAndReplaceList == null
				? new ArrayList<>()
				: new ArrayList<>(matchAndReplaceList);
		updateMatchAndReplaceButtonText();
		notifyManualChange();
	}

	public List<MatchAndReplace> getMatchAndReplaceList() {
		return matchAndReplaceList;
	}

	public URI getScopeUrl() {
		if (restrictToScope.isSelected()) {
			try {
				URI scopeUrl = new URI(restrictToScopeText.getText());
				return scopeUrl;
			} catch (URISyntaxException e) {
				return null;
			}
		}
		return null;
	}

	private void showValidationFailedDialog(String text) {
		JOptionPane.showMessageDialog(this, text, "Validation Failed", JOptionPane.WARNING_MESSAGE);
	}

	private void setupContextMenu() {
		if (autoManagedMode) {
			return;
		}
		headersToReplaceText.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseReleased(MouseEvent event) {
				if (autoManagedMode && !manualOverride) {
					return;
				}
				if (event.getButton() == MouseEvent.BUTTON3 && headersToReplaceText.getSelectedText() != null
						&& !tokenPanels.isEmpty()) {
					JPopupMenu contextMenu = new JPopupMenu();
					for (TokenPanel tokenPanel : tokenPanels) {
						JMenuItem item = new JMenuItem("Set Insertion Point for " + tokenPanel.getTokenName());
						String textWithReplacement = headersToReplaceText.getText().substring(0,
								headersToReplaceText.getSelectionStart()) + Globals.INSERTION_POINT_IDENTIFIER
								+ tokenPanel.getTokenName() + Globals.INSERTION_POINT_IDENTIFIER
								+ headersToReplaceText.getText().substring(headersToReplaceText.getSelectionEnd());
						item.addActionListener(e -> headersToReplaceText.setText(textWithReplacement));
						contextMenu.add(item);
					}
					contextMenu.show(event.getComponent(), event.getX(), event.getY());
				} else {
					super.mouseReleased(event);
				}
			}
		});
	}

	/**
	 * Adjusts the panel so it behaves as an auto-managed session (created from the
	 * registry, not by hand): the controls are disabled, unless the panel is
	 * manually editable (the {@code unauth} and {@code invalid} tabs), in which
	 * case every control is editable from the start so the first user edit can
	 * freeze the tab. The **Revert to auto** button is always shown, but enabled
	 * only for a frozen auto tab (a manual override).
	 */
	public void setAutoManagedMode(boolean autoManaged) {
		autoManagedMode = autoManaged;
		boolean editable = !autoManaged || manualOverride || manuallyEditable;
		if (buttonPanel != null) {
			buttonPanel.setVisible(true);
			addTokenButton.setEnabled(editable);
			matchAndReplaceButton.setEnabled(editable);
			infoButton.setEnabled(editable);
		}
		if (revertToAutoButton != null) {
			revertToAutoButton.setVisible(true);
			revertToAutoButton.setEnabled(autoManaged && manualOverride);
		}
		headersToReplaceText.setEditable(editable);
		headersToRemoveText.setEditable(editable);
		addIfMissing.setEnabled(editable);
		removeHeaders.setEnabled(editable);
		filterRequestsWithSameHeader.setEnabled(editable);
		restrictToScope.setEnabled(editable);
		testCors.setEnabled(editable);
		restrictToScopeText.setEditable(editable);
		boolean autoAppearance = autoManaged && !manualOverride;
		headersToReplaceText.setBackground(autoAppearance
				? UIManager.getColor("TextArea.inactiveBackground")
				: UIManager.getColor("TextArea.background"));
		headersToRemoveText.setBackground(autoAppearance
				? UIManager.getColor("TextArea.inactiveBackground")
				: UIManager.getColor("TextArea.background"));
		headersToReplaceText.setToolTipText(autoAppearance
				? "Auto-managed session - headers are kept in sync with the Sessions tab. The first edit freezes this tab; use Revert to auto to resume sync."
				: "eg:\nCookie: session=06q7c9fj33rhb72f6qb60f52s6\nCookie: csrf=somevalue\nAnyHeader: key=value\n\nCookie lines replace only the listed cookies that are present and keep all other cookies; check Add if Missing to add absent ones.\nA Cookie line with a bare name (without =) removes that cookie.");
		updateGui();
	}

	public boolean isAutoManagedMode() {
		return autoManagedMode;
	}

	public StatusPanel getStatusPanel() {
		return statusPanel;
	}

	public String getHeadersToReplaceText() {
		return headersToReplaceText.getText();
	}

	public void setHeadersToReplaceText(String text) {
		this.headersToReplaceText.setText(text);
	}

	public String getHeadersToRemoveText() {
		return headersToRemoveText.getText();
	}

	public void setHeadersToRemoveText(String text) {
		this.headersToRemoveText.setText(text);
	}

	public void appendHeadersToReplaceText(String selectedText) {
		if (getHeadersToReplaceText().endsWith("\n") || getHeadersToReplaceText().isEmpty()) {
			setHeadersToReplaceText(getHeadersToReplaceText() + selectedText);
		} else {
			setHeadersToReplaceText(getHeadersToReplaceText() + "\n" + selectedText);
		}
	}

	public boolean isRemoveHeaders() {
		return removeHeaders.isSelected();
	}

	public void setRemoveHeaders(boolean removeHeaders) {
		if (this.removeHeaders.isSelected() == removeHeaders) {
			return;
		}
		this.removeHeaders.setSelected(removeHeaders);
		updateGui();
		// Programmatic setSelected does not fire the click listener above, so
		// notify here; suppressed during auto-tab regeneration/restore.
		notifyManualChange();
	}

	public boolean isFilterRequestsWithSameHeader() {
		return filterRequestsWithSameHeader.isSelected();
	}

	public void setFilterRequestsWithSameHeader(boolean filterRequestsWithSameHeader) {
		this.filterRequestsWithSameHeader.setSelected(filterRequestsWithSameHeader);
	}

	public boolean isRestrictToScope() {
		return restrictToScope.isSelected();
	}

	public void setTestCors(boolean testCors) {
		this.testCors.setSelected(testCors);
	}

	public boolean isTestCors() {
		return testCors.isSelected();
	}

	public boolean isAddIfMissing() {
		return addIfMissing.isSelected();
	}

	public void setAddIfMissing(boolean addIfMissing) {
		if (this.addIfMissing.isSelected() == addIfMissing) {
			return;
		}
		this.addIfMissing.setSelected(addIfMissing);
		// Programmatic setSelected does not fire the click listener above, so
		// notify here; suppressed during auto-tab regeneration/restore.
		notifyManualChange();
	}

	public void setRestrictToScope(boolean restrictToScope) {
		this.restrictToScope.setSelected(restrictToScope);
		updateGui();
	}

	public void setRestrictToScopeText(String text) {
		this.restrictToScopeText.setText(text);
	}
	public String getRestrictToScopeText() {
		return restrictToScopeText.getText();
	}

	public ArrayList<TokenPanel> getTokenPanelList() {
		return tokenPanels;
	}

	public String getSessionName() {
		return sessionName;
	}

	public void setSessionName(String sessionName) {
		this.sessionName = sessionName;
	}
}
