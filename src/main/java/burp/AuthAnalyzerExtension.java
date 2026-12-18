package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;

import com.protect7.authanalyzer.controller.HttpListener;
import com.protect7.authanalyzer.gui.util.AuthAnalyzerMenu;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.DataStorageProvider;
import com.protect7.authanalyzer.util.Globals;

public class AuthAnalyzerExtension implements BurpExtension {

	public static MontoyaApi api;
	public static MainPanel mainPanel;
	private Registration menuRegistration;
	private Registration httpHandlerRegistration;
	private Registration proxyRequestHandlerRegistration;

	@Override
	public void initialize(MontoyaApi api) {
		AuthAnalyzerExtension.api = api;
		api.extension().setName(Globals.EXTENSION_NAME);
		mainPanel = new MainPanel();
		api.userInterface().registerSuiteTab(Globals.EXTENSION_NAME, mainPanel);
		menuRegistration = api.userInterface().menuBar().registerMenu(new AuthAnalyzerMenu(Globals.EXTENSION_NAME));
		HttpListener httpListener = new HttpListener();
		httpHandlerRegistration = api.http().registerHttpHandler(httpListener);
		proxyRequestHandlerRegistration = api.proxy().registerRequestHandler(httpListener);
		api.extension().registerUnloadingHandler(this::extensionUnloaded);
		api.logging().logToOutput(Globals.EXTENSION_NAME + " successfully started");
		api.logging().logToOutput("Version " + Globals.VERSION);
		api.logging().logToOutput("Created by Simon Reinhart");
	}

	public void extensionUnloaded() {
		deregisterRegistration(menuRegistration);
		menuRegistration = null;
		deregisterRegistration(httpHandlerRegistration);
		httpHandlerRegistration = null;
		deregisterRegistration(proxyRequestHandlerRegistration);
		proxyRequestHandlerRegistration = null;
		if (mainPanel != null) {
			deregisterRegistration(mainPanel.getContextMenuRegistration());
		}
		// Release background resources: shut down the analyzer thread pool
		CurrentConfig.getCurrentConfig().setRunning(false);
		try {
			mainPanel.getConfigurationPanel().createSessionObjects(false);
			DataStorageProvider.saveSetup();
		} catch (Exception e) {
			api.logging().logToOutput("INFO: Session Setup not stored due to invalid data.");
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
