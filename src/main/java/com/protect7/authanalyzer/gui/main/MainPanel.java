package com.protect7.authanalyzer.gui.main;

import java.awt.BorderLayout;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.border.EmptyBorder;

import com.protect7.authanalyzer.auth.ManualRefreshService;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.controller.ContextMenuController;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.Registration;

public class MainPanel extends JPanel {

	private static final long serialVersionUID = -8438576029794021570L;
	private final ConfigurationPanel configurationPanel;
	private final JSplitPane splitPane;
	private final CenterPanel centerPanel;
	private final SessionsPanel sessionsPanel;
	private final SettingsPanel settingsPanel;
	private final JTabbedPane outerPane;
	private final Registration contextMenuRegistration;
	private final ManualRefreshService manualRefreshService;

	public MainPanel() {
		setLayout(new BorderLayout(10, 10));
		setBorder(new EmptyBorder(5, 5, 5, 5));
		sessionsPanel = new SessionsPanel();
		settingsPanel = new SettingsPanel();
		configurationPanel = new ConfigurationPanel(this);
		centerPanel = new CenterPanel(this);
		JScrollPane scrollPane = new JScrollPane(configurationPanel);
		scrollPane.getVerticalScrollBar().setUnitIncrement(20);
		splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, scrollPane, centerPanel);
		splitPane.setDividerSize(5);

		JPanel analyzerPanel = new JPanel(new BorderLayout());
		analyzerPanel.add(splitPane, BorderLayout.CENTER);

		outerPane = new JTabbedPane(JTabbedPane.TOP);
		outerPane.addTab("Sessions", sessionsPanel);
		outerPane.addTab("Analyzer", analyzerPanel);
		outerPane.addTab("Settings", settingsPanel);
		outerPane.setSelectedIndex(1);
		add(outerPane, BorderLayout.CENTER);

		manualRefreshService = new ManualRefreshService(SessionRegistry.getInstance());
		contextMenuRegistration = AuthAnalyzerExtension.api.userInterface()
				.registerContextMenuItemsProvider(new ContextMenuController(configurationPanel, manualRefreshService));
		configurationPanel.loadAutoStoredData();
	}

	public void updateDividerLocation() {
		double configPanelHeight = configurationPanel.getPreferredSize().getHeight();
		double currentSize = getSize().getHeight();
		double relation = configPanelHeight / currentSize;
		if (relation > 0.0 && relation < 1.0) {
			splitPane.setDividerLocation(relation);
		} else {
			splitPane.setResizeWeight(0.2d);
		}
	}

	public CenterPanel getCenterPanel() {
		return centerPanel;
	}

	public ConfigurationPanel getConfigurationPanel() {
		return configurationPanel;
	}

	public SessionsPanel getSessionsPanel() {
		return sessionsPanel;
	}

	public SettingsPanel getSettingsPanel() {
		return settingsPanel;
	}

	public void selectSettingsTab() {
		outerPane.setSelectedComponent(settingsPanel);
	}

	public Registration getContextMenuRegistration() {
		return contextMenuRegistration;
	}

	/** Releases resources held by this panel (registry listeners). */
	public void dispose() {
		manualRefreshService.close();
		sessionsPanel.dispose();
		centerPanel.dispose();
		configurationPanel.dispose();
	}
}
