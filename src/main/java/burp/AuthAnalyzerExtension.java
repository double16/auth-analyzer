package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.ui.Theme;

import java.beans.PropertyChangeListener;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

import com.protect7.authanalyzer.auth.AffectedToolSettings;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.auth.SessionKeeperAction;
import com.protect7.authanalyzer.controller.HttpListener;
import com.protect7.authanalyzer.gui.util.AuthAnalyzerMenu;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.DataStorageProvider;
import com.protect7.authanalyzer.util.Globals;
import com.protect7.authanalyzer.util.ThemeHelper;

public class AuthAnalyzerExtension implements BurpExtension {

	public static MontoyaApi api;
	public static MainPanel mainPanel;
	private Registration menuRegistration;
	private Registration httpHandlerRegistration;
	private Registration proxyRequestHandlerRegistration;
	private Registration sessionHandlingActionRegistration;
	private PropertyChangeListener themeChangeListener;

	@Override
	public void initialize(MontoyaApi api) {
		AuthAnalyzerExtension.api = api;
		api.extension().setName(Globals.EXTENSION_NAME);
		ThemeHelper.setThemeProvider(() -> api.userInterface().currentTheme() == Theme.DARK);
		themeChangeListener = evt -> {
			if ("lookAndFeel".equals(evt.getPropertyName())) {
				refreshThemedComponents();
			}
		};
		UIManager.addPropertyChangeListener(themeChangeListener);
		// Restore persisted session-keeper tool selection before any UI is
		// built, so the Sessions tab checkboxes reflect the saved choice.
		AffectedToolSettings.load();
		mainPanel = new MainPanel();
		api.userInterface().registerSuiteTab(Globals.EXTENSION_NAME, mainPanel);
		menuRegistration = api.userInterface().menuBar().registerMenu(new AuthAnalyzerMenu(Globals.EXTENSION_NAME));
		HttpListener httpListener = new HttpListener();
		httpHandlerRegistration = api.http().registerHttpHandler(httpListener);
		proxyRequestHandlerRegistration = api.proxy().registerRequestHandler(httpListener);
		sessionHandlingActionRegistration = api.http().registerSessionHandlingAction(new SessionKeeperAction());
		api.extension().registerUnloadingHandler(this::extensionUnloaded);
		api.logging().logToOutput(Globals.EXTENSION_NAME + " successfully started");
		api.logging().logToOutput("Version " + Globals.VERSION);
		api.logging().logToOutput("Created by Simon Reinhart, Improved by Patrick Double");
	}

	public void extensionUnloaded() {
		if (themeChangeListener != null) {
			UIManager.removePropertyChangeListener(themeChangeListener);
			themeChangeListener = null;
		}
		ThemeHelper.resetThemeProvider();
		deregisterRegistration(menuRegistration);
		menuRegistration = null;
		deregisterRegistration(httpHandlerRegistration);
		httpHandlerRegistration = null;
		deregisterRegistration(proxyRequestHandlerRegistration);
		proxyRequestHandlerRegistration = null;
		deregisterRegistration(sessionHandlingActionRegistration);
		sessionHandlingActionRegistration = null;
		if (mainPanel != null) {
			mainPanel.dispose();
			deregisterRegistration(mainPanel.getContextMenuRegistration());
		}
		// Release background resources: shut down the analyzer thread pool
		CurrentConfig.getCurrentConfig().setRunning(false);
		SessionRegistry.getInstance().closeProvider();
		try {
			mainPanel.getConfigurationPanel().createSessionObjects(false);
			DataStorageProvider.saveSetup();
		} catch (Exception e) {
			api.logging().logToOutput("INFO: Session Setup not stored due to invalid data.");
		}
	}

	private void refreshThemedComponents() {
		if (mainPanel == null) {
			return;
		}
		Runnable refresh = () -> ThemeHelper.refreshThemeTree(mainPanel);
		if (SwingUtilities.isEventDispatchThread()) {
			refresh.run();
		} else {
			SwingUtilities.invokeLater(refresh);
		}
	}

	private static void deregisterRegistration(Registration registration) {
		if (registration != null) {
			try {
				registration.deregister();
			} catch (Exception e) {
				api.logging().logToOutput("INFO: Deregistration failed during unload: " + e.getMessage());
			}
		}
	}
}
