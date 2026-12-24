package com.protect7.authanalyzer.support;

import org.junit.After;
import org.junit.BeforeClass;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.auth.JwtAuthFlowProvider;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.ThemeHelper;

/**
 * Base class for unit tests that construct Burp Montoya API objects. Installs
 * the in-memory test factory once per test class and tears down the shared
 * singletons (extension main panel and the session registry) after each test.
 */
public abstract class AbstractTest {

	@BeforeClass
	public static void bootstrapMontoyaFactory() {
		TestObjectFactory.install();
	}

	@After
	public void resetSharedState() {
		if (AuthAnalyzerExtension.mainPanel != null) {
			AuthAnalyzerExtension.mainPanel.dispose();
			AuthAnalyzerExtension.mainPanel = null;
		}
		ThemeHelper.resetThemeProvider();
		CurrentConfig config = CurrentConfig.getCurrentConfig();
		config.clearSessionList();
		config.getRequestFilterList().clear();
		config.setTableModel(null);
		SessionRegistry registry = SessionRegistry.getInstance();
		registry.clear();
		registry.setProvider(new JwtAuthFlowProvider());
	}
}
